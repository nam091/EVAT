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
const PASSWORD = "Demo@12345";
const SHOTS = "/tmp/verify_4";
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

function fingerprintFor(pid, title, rule = "R1") {
  return crypto.createHash("sha256").update(`${pid}|${title}|${rule}`).digest("hex");
}

function docxText(docxPath) {
  const script = `import html, re, sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
xml = z.read("word/document.xml").decode("utf-8")
xml = xml.replace("</w:p>", "\\n")
text = html.unescape(re.sub(r"<[^>]+>", "", xml))
print(text)`;
  fs.writeFileSync("/tmp/verify_4_docx_text.py", script);
  return execSync(`python3 /tmp/verify_4_docx_text.py ${JSON.stringify(docxPath)}`, { encoding: "utf-8", maxBuffer: 20 * 1024 * 1024 });
}

async function waitRunIdle(page, timeout = 90000) {
  return waitUntil(async () => {
    const text = await page.getByTestId("sim-run").innerText();
    return text.includes("Chạy") && !text.includes("Tạm dừng") && !text.includes("Tiếp tục");
  }, timeout, 300);
}

async function openSimMenu(page) {
  if ((await page.getByTestId("sim-more-panel").count()) === 0) {
    await page.getByTestId("sim-more-menu").click();
  }
  await page.getByTestId("sim-more-panel").waitFor({ timeout: 10000 });
}

async function closeSimMenu(page) {
  if ((await page.getByTestId("sim-more-panel").count()) > 0) {
    await page.keyboard.press("Escape");
    await page.waitForTimeout(220);
  }
}

async function waitToastsGone(page, timeout = 8000) {
  await waitUntil(async () => (await page.locator(".toast-item").count()) === 0, timeout, 250);
}

async function drawerOverflow(dialog) {
  return dialog.evaluate((panel) => {
    const vw = window.innerWidth;
    const rect = panel.getBoundingClientRect();
    const offenders = Array.from(panel.querySelectorAll("*"))
      .filter((el) => {
        const r = el.getBoundingClientRect();
        return r.width > 0 && r.right > vw + 1;
      })
      .slice(0, 5)
      .map((el) => ({ tag: el.tagName, testid: el.getAttribute("data-testid"), right: Math.round(el.getBoundingClientRect().right) }));
    return { panelRight: Math.round(rect.right), viewportWidth: vw, offenders };
  });
}

async function waitUntil(fn, timeout = 30000, interval = 300) {
  const started = Date.now();
  while (Date.now() - started < timeout) {
    if (await fn()) return true;
    await new Promise((resolve) => setTimeout(resolve, interval));
  }
  return false;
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

async function refreshRegistry(page) {
  await page.getByTestId("version-pill").click();
  await page.getByTestId("version-refresh").click();
  await page.waitForTimeout(800);
}

async function addPeopleViaUi(page, { key, owner, zone, tier, actor, mfa = false, pam = false, edr = false }) {
  await page.getByTestId("inspector-add-asset").click();
  const dialog = page.getByRole("dialog", { name: "Thêm asset" });
  await dialog.getByTestId("new-asset-key").fill(key);
  await dialog.getByTestId("new-asset-owner").fill(owner);
  await dialog.getByTestId("new-asset-zone").selectOption(zone);
  await dialog.getByTestId("new-asset-component-type").selectOption("people_actor");
  await dialog.getByTestId("people-actor-form").waitFor({ timeout: 30000 });
  await dialog.getByTestId("new-asset-privilege-tier").selectOption(tier);
  await dialog.getByTestId("new-asset-actor-label").fill(actor);
  if (mfa) await dialog.getByTestId("new-asset-has-mfa").check();
  if (pam) await dialog.getByTestId("new-asset-has-pam-jit").check();
  if (edr) await dialog.getByTestId("new-asset-endpoint-edr").check();
  await dialog.getByTestId("asset-modal-save").click();
  await page.getByTestId(`asset-card-${key}`).waitFor({ timeout: 60000 });
}

const CHROME_PATH = process.env.CHROME_PATH || path.join(os.homedir(), ".cache/ms-playwright/chromium-1260/chrome-linux64/chrome");
const browser = await chromium.launch({ headless: true, executablePath: CHROME_PATH, args: ["--no-sandbox"] });
const stamp = Date.now();
const projectName = "M4 Live " + stamp;
const SECRET_NOTES = "SECRET-NOTES-LIVE-M4-XYZ";
const SECRET_EVIDENCE = "RAW-EVIDENCE-LIVE-M4-XYZ";

try {
  const lead = await loginAs(browser, "va-lead");
  const leadPage = lead.page;
  const leadToken = await pageToken(leadPage);
  check("va_lead_login", lead.me.role === "VA_LEAD" && lead.me.permissions.write_project_data === true, {
    role: lead.me.role,
    permissions: lead.me.permissions,
  });
  const sidebarText = await leadPage.getByTestId("sidebar").innerText();
  check("sidebar_version_v460", sidebarText.includes("v4.6.0 · Air-gapped"), { snippet: sidebarText.replace(/\n/g, " | ").slice(0, 120) });

  const pid = await createProjectViaUi(leadPage, projectName, "CLOUD_ZDR");
  step("project_created", { pid, projectName });

  const engPre = await loginAs(browser, "va-engineer");
  const engSubject = engPre.me.subject;
  check("va_engineer_login", engPre.me.role === "VA_ENGINEER" && engPre.me.permissions.write_project_data === true, {
    role: engPre.me.role,
    subject: engSubject,
  });
  await closeSession(engPre, "va-engineer-pre");
  const devPre = await loginAs(browser, "dev-infra");
  const devSubject = devPre.me.subject;
  check("dev_infra_login", devPre.me.role === "DEV_INFRA" && devPre.me.permissions.write_project_data === false, {
    role: devPre.me.role,
    subject: devSubject,
  });
  await closeSession(devPre, "dev-infra-pre");

  const memberEng = await api(leadToken, "POST", `/projects/${pid}/members`, { user_subject: engSubject, role: "VA_ENGINEER" });
  const memberDev = await api(leadToken, "POST", `/projects/${pid}/members`, { user_subject: devSubject, role: "DEV_INFRA" });
  check("members_added", memberEng.status === 201 && memberDev.status === 201, { eng: memberEng.status, dev: memberDev.status });

  const baseAssets = [
    { asset_key: "ing-public", owner_team: "Team-Infra", zone: "DMZ", selectors: { component_type: "ingress_gateway" }, exposure_flags: { is_public_ingress: true, has_network_policy_ingress: false, has_network_policy_egress: false } },
    { asset_key: "svc-payment-gw", owner_team: "Team-Payment", zone: "APP", selectors: { component_type: "service_api" }, exposure_flags: { is_public_ingress: true, has_network_policy_ingress: false } },
    { asset_key: "db-core", owner_team: "Team-Data", zone: "DATA", selectors: { component_type: "database" }, exposure_flags: { has_network_policy_ingress: false } },
  ];
  for (const asset of baseAssets) {
    const res = await api(leadToken, "POST", `/projects/${pid}/assets`, asset);
    if (res.status !== 201) throw new Error("asset create failed " + JSON.stringify(res));
  }
  await refreshRegistry(leadPage);
  await leadPage.getByTestId("asset-card-ing-public").waitFor({ timeout: 60000 });

  await addPeopleViaUi(leadPage, { key: "people-customer", owner: "Khách hàng", zone: "EXTERNAL", tier: "STANDARD_USER", actor: "Khách hàng" });
  await addPeopleViaUi(leadPage, { key: "people-admin", owner: "Team-IAM", zone: "APP", tier: "PRIVILEGED_ADMIN", actor: "Quản trị viên" });
  const peopleCardText = await leadPage.getByTestId("asset-card-people-admin").innerText();
  check("people_actor_added_via_ui", peopleCardText.includes("Quản trị đặc quyền") && peopleCardText.includes("Quản trị viên"), {
    card: peopleCardText.replace(/\n/g, " | "),
  });

  await leadPage.getByTestId("asset-card-people-admin").click();
  const peopleDialog = leadPage.getByRole("dialog", { name: "Asset · people-admin" });
  await peopleDialog.getByTestId("people-actor-section").waitFor({ timeout: 30000 });
  const peopleForm = {
    tier: await peopleDialog.getByTestId("asset-privilege-tier").inputValue(),
    actor: await peopleDialog.getByTestId("asset-actor-label").inputValue(),
    mfa: await peopleDialog.getByTestId("asset-identity-has-mfa").isChecked(),
    pam: await peopleDialog.getByTestId("asset-identity-has-pam-jit").isChecked(),
    edr: await peopleDialog.getByTestId("asset-identity-endpoint-edr").isChecked(),
  };
  await leadPage.waitForTimeout(350);
  const peopleOverflow = await drawerOverflow(peopleDialog);
  await waitToastsGone(leadPage);
  await leadPage.screenshot({ path: path.join(SHOTS, "03-people-form.png") });
  check("asset_drawer_people_no_overflow", peopleOverflow.panelRight <= peopleOverflow.viewportWidth && peopleOverflow.offenders.length === 0, peopleOverflow);
  check(
    "people_form_ui",
    peopleForm.tier === "PRIVILEGED_ADMIN" && peopleForm.actor === "Quản trị viên" && peopleForm.mfa === false && peopleForm.pam === false && peopleForm.edr === false,
    peopleForm,
  );
  const peopleSourceMfa = await peopleDialog.getByTestId("asset-identity-source-has-mfa").innerText();
  const peopleAssetsRes = await api(leadToken, "GET", `/projects/${pid}/assets`);
  const peopleAdminAsset = (peopleAssetsRes.data || []).find((asset) => asset.asset_key === "people-admin");
  const peopleFlagSources = peopleAdminAsset?.selectors?._flag_sources || {};
  check(
    "evidence_grounding_people_flags",
    peopleFlagSources.has_mfa === "MANUAL" && peopleFlagSources.has_pam_jit === "MANUAL" && peopleFlagSources.endpoint_edr === "MANUAL" && peopleSourceMfa.includes("Khai báo tay"),
    { flagSources: peopleFlagSources, sourceTag: peopleSourceMfa },
  );
  await peopleDialog.getByRole("button", { name: "Hủy" }).click();
  await peopleDialog.waitFor({ state: "detached", timeout: 30000 });

  const flows = [
    { flow_key: "people-customer->ing-public:https", crosses_trust_boundary: true, data_class: ["PII"], auth_mode: "NONE", op_type: "WRITE", has_object_id_param: false },
    { flow_key: "ing-public->svc-payment-gw:https", crosses_trust_boundary: true, data_class: ["PII"], auth_mode: "JWT", op_type: "WRITE", has_object_id_param: true, object_level_authz_verified: "VERIFIED_FALSE" },
    { flow_key: "svc-payment-gw->db-core:postgres-tls", crosses_trust_boundary: true, data_class: ["FINANCIAL_TX"], auth_mode: "MTLS", op_type: "WRITE", has_object_id_param: false },
    { flow_key: "people-admin->svc-payment-gw:https", crosses_trust_boundary: true, data_class: ["PII"], auth_mode: "JWT", op_type: "WRITE", has_object_id_param: false },
  ];
  for (const flow of flows) {
    const res = await api(leadToken, "POST", `/projects/${pid}/flows`, flow);
    if (res.status !== 201) throw new Error("flow create failed " + JSON.stringify(res));
  }
  const findings = [
    { title: "CVE Payment Gateway", severity: "High", rule_id: "CVE-2026-0002", target_key: "svc-payment-gw" },
    { title: "CVE Core DB", severity: "Critical", rule_id: "CVE-2026-0001", target_key: "db-core" },
  ];
  for (const finding of findings) {
    const res = await api(leadToken, "POST", `/projects/${pid}/findings`, {
      fingerprint: fingerprintFor(pid, finding.title, finding.rule_id),
      jira_tag: "VA-CVE",
      owner_type: "APP",
      owner_team: "Team-Payment",
      severity: finding.severity,
      title: finding.title,
      rule_id: finding.rule_id,
      target_key: finding.target_key,
      vex_status: "AFFECTED",
      status: "OPEN",
      evidence_summary: "cvss=9.8",
      recommendation: "Upgrade",
      affected_asset_keys: [finding.target_key],
      sac_exploit_notes: SECRET_NOTES,
      va_raw_evidence: SECRET_EVIDENCE,
    });
    if (res.status !== 201) throw new Error("finding create failed " + JSON.stringify(res));
  }
  await refreshRegistry(leadPage);
  await leadPage.getByTestId("asset-card-people-customer").waitFor({ timeout: 60000 });
  const assetsRes = await api(leadToken, "GET", `/projects/${pid}/assets`);
  const assetByKey = Object.fromEntries((assetsRes.data || []).map((asset) => [asset.asset_key, asset]));
  const entryCustomer = assetByKey["people-customer"].asset_id;
  const entryAdmin = assetByKey["people-admin"].asset_id;
  const targetDb = assetByKey["db-core"].asset_id;
  step("graph_seeded", { assets: assetsRes.data.length, flows: flows.length, findings: findings.length });

  await leadPage.getByTestId("mode-simulate").click();
  await leadPage.getByTestId("simulation-workspace").waitFor({ timeout: 30000 });
  await openSimMenu(leadPage);
  await leadPage.getByTestId("sim-auto-generate").click();
  await leadPage.getByText(/Đã tự sinh rủi ro — \d+ mới/).waitFor({ timeout: 60000 });
  await leadPage.getByTestId("topology-node-risk-people-customer").waitFor({ timeout: 30000 });
  const risksAfterGenerate = await api(leadToken, "GET", `/projects/${pid}/risks`);
  const peopleRisk = (risksAfterGenerate.data || []).find((risk) => risk.rule_id === "PEOPLE-003" && risk.asset_key === "people-customer");
  check(
    "auto_generate_risks_ui",
    risksAfterGenerate.status === 200 && risksAfterGenerate.data.length >= 30 && Boolean(peopleRisk),
    { count: risksAfterGenerate.data?.length, peopleRisk: peopleRisk?.rule_id },
  );

  await leadPage.getByTestId("inspector-toggle").click();
  await leadPage.waitForTimeout(300);
  await leadPage.getByTestId("asset-card-people-customer").click();
  const customerDialog = leadPage.getByRole("dialog", { name: "Asset · people-customer" });
  await customerDialog.getByTestId("asset-tab-risks").click();
  await customerDialog.getByTestId("risk-card-PEOPLE-003").waitFor({ timeout: 30000 });
  const peopleRiskCardText = await customerDialog.getByTestId("risk-card-PEOPLE-003").innerText();
  const riskFooterSaveCount = await customerDialog.getByTestId("asset-save").count();
  await customerDialog.getByTestId("risk-more-PEOPLE-003").click();
  await customerDialog.getByTestId("risk-edit-condition-PEOPLE-003").click();
  await customerDialog.getByTestId("risk-condition-PEOPLE-003-builder").waitFor({ timeout: 30000 });
  await customerDialog.getByTestId("risk-condition-PEOPLE-003-op-OR").click();
  await leadPage.waitForTimeout(350);
  const riskOverflow = await drawerOverflow(customerDialog);
  await waitToastsGone(leadPage);
  await leadPage.screenshot({ path: path.join(SHOTS, "04-risk-condition.png") });
  check(
    "risk_card_compact_actions_no_mitre_duplicate",
    peopleRiskCardText.includes("MITRE T1078") &&
      !peopleRiskCardText.includes("MITRE:T1078") &&
      peopleRiskCardText.includes("Suy luận") &&
      riskFooterSaveCount === 0 &&
      riskOverflow.panelRight <= riskOverflow.viewportWidth &&
      riskOverflow.offenders.length === 0,
    { card: peopleRiskCardText.replace(/\n/g, " | ").slice(0, 220), footerSave: riskFooterSaveCount, overflow: riskOverflow },
  );
  await customerDialog.getByTestId("risk-save-condition-PEOPLE-003").click();
  await leadPage.getByText("Đã lưu điều kiện", { exact: true }).waitFor({ timeout: 60000 });
  const conditionSaved = await waitUntil(async () => {
    const res = await api(leadToken, "GET", `/projects/${pid}/risks`);
    const risk = (res.data || []).find((item) => item.risk_id === peopleRisk.risk_id);
    return risk?.condition_tree?.op === "OR";
  }, 15000);
  check("condition_and_or_edited_ui", conditionSaved, { risk_id: peopleRisk.risk_id });
  await customerDialog.getByRole("button", { name: "Đóng", exact: true }).last().click();
  await customerDialog.waitFor({ state: "detached", timeout: 30000 });
  await leadPage.getByTestId("inspector-toggle").click();
  await leadPage.waitForTimeout(300);

  await leadPage.getByTestId("sim-posture-check").click();
  await leadPage.getByTestId("posture-suite-drawer").waitFor({ timeout: 60000 });
  await leadPage.getByTestId("posture-confidence-score").waitFor({ timeout: 60000 });
  const postureScore = await leadPage.getByTestId("posture-confidence-score").innerText();
  const postureText = await leadPage.getByTestId("posture-suite-drawer").innerText();
  const postureLower = postureText.toLowerCase();
  const postureReplayCount = await leadPage.locator('[data-testid^="posture-replay-"]').count();
  await leadPage.waitForTimeout(3600);
  await leadPage.screenshot({ path: path.join(SHOTS, "06-posture-suite.png") });
  check(
    "posture_suite_drawer",
    postureScore.includes("%") &&
      postureLower.includes("độ tin cậy mô hình") &&
      postureLower.includes("top choke points") &&
      postureLower.includes("blast radius") &&
      postureLower.includes("tc-04") &&
      postureLower.includes("pb-01") &&
      postureLower.includes("fail") &&
      postureReplayCount > 0,
    { score: postureScore, replayButtons: postureReplayCount, snippet: postureText.replace(/\n/g, " | ").slice(0, 260) },
  );
  await leadPage.locator('[data-testid^="posture-replay-"]').first().click();
  await leadPage.getByTestId("simulation-overlay").waitFor({ timeout: 30000 });
  await leadPage.getByTestId("log-step-1").waitFor({ timeout: 30000 });
  const replayStep = await leadPage.getByTestId("simulation-overlay").getAttribute("data-current-step");
  const replayLog = await leadPage.getByTestId("exploitation-log").innerText();
  await leadPage.waitForTimeout(350);
  await leadPage.screenshot({ path: path.join(SHOTS, "07-posture-replay.png") });
  check(
    "posture_replay_animation",
    Boolean(replayStep) && replayLog.includes("Nhật ký khai thác trực tiếp") && (await leadPage.getByTestId("log-step-1").count()) === 1,
    { currentStep: replayStep, logSnippet: replayLog.replace(/\n/g, " | ").slice(0, 180) },
  );
  await openSimMenu(leadPage);
  await leadPage.getByTestId("sim-reset").click();
  await leadPage.getByTestId("sim-more-panel").waitFor({ state: "detached", timeout: 10000 });
  await leadPage.getByTestId("simulation-overlay").waitFor({ state: "detached", timeout: 30000 });

  await leadPage.getByTestId("sim-entry-select").selectOption(entryCustomer);
  await leadPage.getByTestId("sim-target-select").selectOption(targetDb);
  await openSimMenu(leadPage);
  await leadPage.getByTestId("sim-actor-select").selectOption("COMPROMISED");
  await leadPage.getByTestId("sim-speed").selectOption("2");
  await closeSimMenu(leadPage);
  await leadPage.getByTestId("sim-run").click();
  await leadPage.getByTestId("log-step-1").waitFor({ timeout: 30000 });
  await leadPage.getByTestId("simulation-overlay").waitFor({ timeout: 30000 });
  await leadPage.waitForTimeout(350);
  const runningOverlay = await leadPage.getByTestId("simulation-overlay").getAttribute("data-current-step");
  const runningLog = await leadPage.getByTestId("exploitation-log").innerText();
  const simLayout = await leadPage.evaluate(() => {
    const canvas = document.querySelector('[data-testid="topology-canvas"]');
    const toolbar = document.querySelector('[data-testid="simulation-toolbar"]');
    const logWrapper = document.querySelector('[data-testid="exploitation-log-wrapper"]');
    const inspector = document.querySelector('[data-testid="inspector-wrapper"]');
    const canvasRect = canvas.getBoundingClientRect();
    const logRect = logWrapper.getBoundingClientRect();
    const zones = ["EXTERNAL", "DMZ", "APP", "DATA"].map((zone) => {
      const el = document.querySelector(`[data-testid="topology-zone-${zone}"]`);
      if (!el) return { zone, present: false };
      const r = el.getBoundingClientRect();
      return {
        zone,
        present: true,
        inside: r.left >= canvasRect.left - 1 && r.right <= canvasRect.right + 1 && r.top >= canvasRect.top - 1 && r.bottom <= canvasRect.bottom + 1,
        left: Math.round(r.left),
        right: Math.round(r.right),
      };
    });
    const buttons = Array.from(toolbar.querySelectorAll("button")).filter(
      (button) => button.getAttribute("data-testid") !== "sim-more-menu" && (button.innerText || "").trim().length > 0,
    );
    return {
      canvasWidth: Math.round(canvasRect.width),
      zoom: document.querySelector('[data-testid="topology-zoom-label"]')?.textContent || "",
      zones,
      directTextButtons: buttons.map((button) => (button.innerText || "").trim()),
      toolbarHeight: Math.round(toolbar.getBoundingClientRect().height),
      logHeight: Math.round(logRect.height),
      logBelowCanvas: logRect.top >= canvasRect.bottom - 1,
      inspectorWidth: Math.round(inspector.getBoundingClientRect().width),
      moreMenu: Boolean(toolbar.querySelector('[data-testid="sim-more-menu"]')),
    };
  });
  const edgeRiskBadges = await leadPage.evaluate(() => {
    const boxes = [
      ...Array.from(document.querySelectorAll('button[data-testid^="topology-node-"]')).map((el) => ({ id: el.getAttribute("data-testid"), rect: el.getBoundingClientRect() })),
      ...Array.from(document.querySelectorAll('[data-testid^="topology-zone-"]')).map((el) => ({ id: el.getAttribute("data-testid"), rect: el.getBoundingClientRect() })),
    ];
    const labels = Array.from(document.querySelectorAll('[data-testid^="topology-edge-label-"]'));
    const badges = [];
    for (const label of labels) {
      const risk = label.querySelector('[data-testid^="topology-edge-risk-"]');
      const pill = label.querySelector("rect");
      if (!risk || !pill) continue;
      const pillRect = pill.getBoundingClientRect();
      const riskRect = risk.getBoundingClientRect();
      const overlaps = boxes
        .filter(({ rect }) => {
          const overlapX = Math.min(riskRect.right, rect.right) - Math.max(riskRect.left, rect.left);
          const overlapY = Math.min(riskRect.bottom, rect.bottom) - Math.max(riskRect.top, rect.top);
          return overlapX > 0.5 && overlapY > 0.5;
        })
        .map(({ id }) => id);
      const centerYDelta = Math.abs((riskRect.top + riskRect.bottom) / 2 - (pillRect.top + pillRect.bottom) / 2);
      const horizontalGap = Math.max(riskRect.left - pillRect.right, pillRect.left - riskRect.right);
      badges.push({
        flow: label.getAttribute("data-flow-key"),
        centerYDelta: Math.round(centerYDelta * 10) / 10,
        horizontalGap: Math.round(horizontalGap * 10) / 10,
        sameRow: centerYDelta <= 1.5 && horizontalGap >= 3,
        overlaps,
      });
    }
    return badges;
  });
  const nodeFlags = await leadPage.evaluate(() =>
    Array.from(document.querySelectorAll('[data-testid^="topology-node-meta-"]')).map((meta) => {
      const spans = Array.from(meta.querySelectorAll("span")).filter((span) => (span.textContent || "").trim().length > 0);
      return {
        node: meta.getAttribute("data-testid"),
        text: (meta.textContent || "").trim(),
        truncated: spans.some((span) => span.scrollWidth > span.clientWidth + 1),
      };
    }),
  );
  const flagNodes = nodeFlags.filter((node) => node.text.includes("Public") || node.text.includes("No NetPol"));
  const peopleNodeInfo = await leadPage.evaluate(() => {
    const pick = (key) => {
      const node = document.querySelector(`[data-testid="topology-node-${key}"]`);
      const keyEl = node?.querySelector(`[data-testid="topology-node-key-${key}"]`);
      const subEl = node?.querySelector(`[data-testid="topology-node-sub-${key}"]`);
      return {
        text: (node?.innerText || "").trim(),
        keyText: (keyEl?.textContent || "").trim(),
        subText: (subEl?.textContent || "").trim(),
        keyFont: keyEl ? Number.parseFloat(getComputedStyle(keyEl).fontSize) : 0,
      };
    };
    return { customer: pick("people-customer"), admin: pick("people-admin") };
  });
  await waitToastsGone(leadPage);
  await leadPage.waitForTimeout(350);
  await leadPage.screenshot({ path: path.join(SHOTS, "01-simulation-running.png") });
  check(
    "simulation_running_overlay_and_log",
    Boolean(runningOverlay) && runningLog.includes("Nhật ký khai thác trực tiếp") && (await leadPage.getByTestId("log-step-1").count()) === 1,
    { currentStep: runningOverlay, logSnippet: runningLog.replace(/\n/g, " | ").slice(0, 220) },
  );
  check(
    "simulation_canvas_wide_and_toolbar_compact",
    simLayout.canvasWidth >= 900 &&
      parseInt(simLayout.zoom, 10) >= 75 &&
      simLayout.zones.every((zone) => zone.present && zone.inside) &&
      simLayout.directTextButtons.length <= 4 &&
      simLayout.toolbarHeight <= 64 &&
      simLayout.logHeight >= 200 &&
      simLayout.logHeight <= 220 &&
      simLayout.logBelowCanvas &&
      simLayout.inspectorWidth === 0 &&
      simLayout.moreMenu,
    simLayout,
  );
  check(
    "edge_risk_badge_same_row_no_overlap",
    edgeRiskBadges.length > 0 &&
      edgeRiskBadges.every((badge) => badge.sameRow && badge.overlaps.length === 0),
    { badges: edgeRiskBadges },
  );
  check(
    "node_exposure_flags_not_truncated",
    flagNodes.length >= 2 && flagNodes.every((node) => !node.truncated),
    { nodes: flagNodes },
  );
  check(
    "people_node_compact_title",
    peopleNodeInfo.customer.keyText === "Khách hàng" &&
      peopleNodeInfo.customer.subText === "Người dùng thường" &&
      peopleNodeInfo.admin.keyText === "Quản trị viên" &&
      peopleNodeInfo.admin.subText === "Quản trị đặc quyền" &&
      peopleNodeInfo.admin.keyFont >= 15.5 &&
      !peopleNodeInfo.admin.text.includes("Team-") &&
      !peopleNodeInfo.customer.text.includes("ACTIVE"),
    peopleNodeInfo,
  );
  const customerReached = await waitUntil(async () => {
    const text = await leadPage.getByTestId("exploitation-log-summary").innerText();
    return text.includes("Đã tới đích") && text.includes("Quản trị đặc quyền") && text.includes("db-core");
  }, 90000, 500);
  const customerSummary = await leadPage.getByTestId("exploitation-log-summary").innerText();
  const customerNodeStatus = await leadPage.getByTestId("sim-node-db-core").getAttribute("data-status");
  check("simulation_customer_reaches_crown_jewel", customerReached && ["EXPLOITED", "CONDITIONAL"].includes(customerNodeStatus), {
    summary: customerSummary.replace(/\n/g, " | "),
    dbStatus: customerNodeStatus,
  });

  await waitRunIdle(leadPage);
  const logCounts = await leadPage.evaluate(() => {
    const summary = document.querySelector('[data-testid="exploitation-log-summary"]')?.innerText || "";
    const steps = Array.from(document.querySelectorAll('[data-testid^="log-step-"]'));
    const counts = {
      EXPLOITED: steps.filter((step) => step.getAttribute("data-status") === "EXPLOITED").length,
      BLOCKED: steps.filter((step) => step.getAttribute("data-status") === "BLOCKED").length,
      CONDITIONAL: steps.filter((step) => step.getAttribute("data-status") === "CONDITIONAL").length,
    };
    return {
      summary,
      counts,
      stepCount: steps.length,
      hasT1566: steps.some((step) => (step.innerText || "").includes("T1566")),
    };
  });
  check(
    "log_counts_match_steps_and_no_fake_actor_block",
    logCounts.summary.includes(`${logCounts.counts.EXPLOITED} khai thác`) &&
      logCounts.summary.includes(`${logCounts.counts.BLOCKED} bị chặn`) &&
      logCounts.summary.includes(`${logCounts.counts.CONDITIONAL} cần xác minh`) &&
      !logCounts.hasT1566,
    logCounts,
  );
  await leadPage.getByTestId("sim-entry-select").selectOption(entryAdmin);
  await leadPage.getByTestId("sim-target-select").selectOption(targetDb);
  await leadPage.getByTestId("sim-run").click();
  const adminReached = await waitUntil(async () => {
    const first = await leadPage.getByTestId("log-step-1").innerText();
    const summary = await leadPage.getByTestId("exploitation-log-summary").innerText();
    return first.includes("people-admin") && summary.includes("Đã tới đích");
  }, 90000, 500);
  const adminSummary = await leadPage.getByTestId("exploitation-log-summary").innerText();
  const adminDbStatus = await leadPage.getByTestId("sim-node-db-core").getAttribute("data-status");
  check("simulation_admin_entry_reaches_target", adminReached && ["EXPLOITED", "CONDITIONAL"].includes(adminDbStatus), {
    summary: adminSummary.replace(/\n/g, " | "),
    dbStatus: adminDbStatus,
  });

  await waitRunIdle(leadPage);
  const risksBeforeWhatIf = await api(leadToken, "GET", `/projects/${pid}/risks`);
  await leadPage.getByTestId("sim-entry-select").selectOption(entryCustomer);
  await leadPage.getByTestId("sim-target-select").selectOption(targetDb);
  await leadPage.getByTestId("sim-what-if-toggle").click();
  const whatIfDialog = leadPage.getByRole("dialog", { name: "What-if — Thử nghiệm kiểm soát" });
  await whatIfDialog.getByTestId("what-if-drawer").waitFor({ timeout: 30000 });
  const experimentLabel = await whatIfDialog.getByTestId("what-if-experiment-label").innerText();
  await whatIfDialog.getByTestId("what-if-mfa").check();
  await whatIfDialog.getByTestId("what-if-netpol-ingress").check();
  await whatIfDialog.getByTestId("what-if-netpol-egress").check();
  await whatIfDialog.getByTestId("what-if-run").click();
  await whatIfDialog.getByTestId("what-if-blocked-badge").waitFor({ timeout: 60000 });
  const blockedBadge = await whatIfDialog.getByTestId("what-if-blocked-badge").innerText();
  await leadPage.waitForFunction(() => {
    const node = document.querySelector('[data-testid="sim-node-people-customer"]');
    return node?.getAttribute("data-status") === "BLOCKED" && document.querySelectorAll('[data-testid="sim-shield"]').length > 0;
  }, null, { timeout: 30000 });
  const whatIfShieldCount = await leadPage.locator('[data-testid="sim-shield"]').count();
  const whatIfStyles = await leadPage.evaluate(() => {
    const badge = document.querySelector('[data-testid="what-if-blocked-badge"]');
    const title = badge?.querySelector("p");
    const shield = document.querySelector('[data-testid="sim-shield"] path');
    return {
      badgeClass: badge?.className || "",
      titleClass: title?.className || "",
      shieldFill: shield?.getAttribute("fill") || "",
    };
  });
  await waitToastsGone(leadPage);
  await leadPage.waitForTimeout(350);
  await leadPage.screenshot({ path: path.join(SHOTS, "02-what-if-blocked.png") });
  const risksAfterWhatIf = await api(leadToken, "GET", `/projects/${pid}/risks`);
  check(
    "what_if_mfa_netpol_blocks_and_is_ram_only",
    experimentLabel.includes("Thử nghiệm — không thay đổi dữ liệu") &&
      blockedBadge.includes("Đường tấn công đã bị chặn tại") &&
      whatIfShieldCount > 0 &&
      whatIfStyles.badgeClass.includes("border-emerald-200") &&
      whatIfStyles.badgeClass.includes("bg-emerald-50") &&
      whatIfStyles.titleClass.includes("text-emerald-700") &&
      whatIfStyles.shieldFill === "#059669" &&
      JSON.stringify(risksBeforeWhatIf.data) === JSON.stringify(risksAfterWhatIf.data),
    {
      blockedBadge: blockedBadge.replace(/\n/g, " | "),
      shields: whatIfShieldCount,
      styles: whatIfStyles,
      risksUnchanged: JSON.stringify(risksBeforeWhatIf.data) === JSON.stringify(risksAfterWhatIf.data),
    },
  );
  await whatIfDialog.getByRole("button", { name: "Đóng", exact: true }).last().click();
  await whatIfDialog.waitFor({ state: "detached", timeout: 30000 });

  await leadPage.getByTestId("sim-entry-select").selectOption(entryCustomer);
  await leadPage.getByTestId("sim-target-select").selectOption(targetDb);
  await openSimMenu(leadPage);
  await leadPage.getByTestId("sim-scenario-name").fill("Khách hàng -> DB trọng yếu");
  await leadPage.getByTestId("sim-save-scenario").click();
  await leadPage.getByText("Đã lưu kịch bản", { exact: true }).waitFor({ timeout: 60000 });
  const scenariosRes = await api(leadToken, "GET", `/projects/${pid}/simulations/scenarios`);
  check("scenario_saved_ui", scenariosRes.status === 200 && scenariosRes.data.length === 1 && scenariosRes.data[0].name === "Khách hàng -> DB trọng yếu", {
    scenarios: scenariosRes.data?.map((item) => item.name),
  });

  await leadPage.goto(BASE + "/#/projects/" + pid + "/kpi");
  await leadPage.getByTestId("kpi-total-findings").waitFor({ timeout: 90000 });
  await leadPage.getByTestId("kpi-export-menu").click();
  await leadPage.getByTestId("kpi-export-word").click();
  const wordDialog = leadPage.getByRole("dialog", { name: "Word Report Preview (.docx)" });
  await wordDialog.getByTestId("word-page").waitFor({ timeout: 90000 });
  await leadPage.waitForTimeout(350);
  const wordStyles = await leadPage.evaluate(() => {
    const dialog = document.querySelector('[role="dialog"][aria-label="Word Report Preview (.docx)"]');
    const page = document.querySelector('[data-testid="word-page"]');
    const dialogStyle = dialog ? getComputedStyle(dialog) : null;
    const pageStyle = page ? getComputedStyle(page) : null;
    return {
      paper: dialog?.getAttribute("data-paper") || "",
      dialogBg: dialogStyle?.backgroundColor || "",
      dialogOpacity: dialogStyle?.opacity || "",
      pageBg: pageStyle?.backgroundColor || "",
      pageOpacity: pageStyle?.opacity || "",
    };
  });
  check(
    "word_preview_opaque_white",
    wordStyles.paper === "true" &&
      wordStyles.dialogBg === "rgb(255, 255, 255)" &&
      wordStyles.dialogOpacity === "1" &&
      wordStyles.pageBg === "rgb(255, 255, 255)" &&
      wordStyles.pageOpacity === "1",
    wordStyles,
  );
  const wordText = await wordDialog.getByTestId("word-page").innerText();
  await waitToastsGone(leadPage);
  await wordDialog.getByTestId("word-section-9").evaluate((el) => el.scrollIntoView({ block: "start" }));
  await leadPage.waitForTimeout(350);
  await leadPage.screenshot({ path: path.join(SHOTS, "05-word-kill-chain.png") });
  const [download] = await Promise.all([leadPage.waitForEvent("download", { timeout: 90000 }), wordDialog.getByTestId("word-download-docx").click()]);
  const docxPath = path.join(SHOTS, "kill-chain.docx");
  await download.saveAs(docxPath);
  const docx = docxText(docxPath);
  check(
    "word_kill_chain_preview_and_docx",
    wordText.includes("9. Kịch bản Đường tấn công & Đánh giá Tự động (Posture & Kill Chain)") &&
      wordText.includes("9.1 Đánh giá Tự động (Posture Suite)") &&
      wordText.includes("Độ tin cậy mô hình") &&
      wordText.includes("TC-04") &&
      wordText.includes("PB-01") &&
      wordText.includes("Top Choke Points") &&
      wordText.includes("Blast Radius") &&
      wordText.includes("Khách hàng -> DB trọng yếu") &&
      wordText.includes("Quản trị đặc quyền") &&
      wordText.includes("Leo thang đặc quyền") &&
      !wordText.includes(SECRET_NOTES) &&
      !wordText.includes(SECRET_EVIDENCE) &&
      docx.includes("9. Kịch bản Đường tấn công & Đánh giá Tự động (Posture & Kill Chain)") &&
      docx.includes("9.1 Đánh giá Tự động (Posture Suite)") &&
      docx.includes("Độ tin cậy mô hình") &&
      docx.includes("TC-04") &&
      docx.includes("PB-01") &&
      docx.includes("Khách hàng -> DB trọng yếu") &&
      docx.includes("people-customer") &&
      docx.includes("db-core") &&
      !docx.includes(SECRET_NOTES) &&
      !docx.includes(SECRET_EVIDENCE),
    { previewSnippet: wordText.slice(-500).replace(/\n/g, " | "), docxSize: fs.statSync(docxPath).size },
  );
  await wordDialog.getByRole("button", { name: "Đóng", exact: true }).last().click();
  await wordDialog.waitFor({ state: "detached", timeout: 30000 });

  const auditRes = await api(leadToken, "GET", "/audit/events?limit=500");
  const eventTypes = (auditRes.data?.events || []).map((record) => record.event?.event_type);
  check(
    "audit_events_m4",
    ["risks.auto_generated", "risk.updated", "simulation.executed", "scenario.saved", "posture.checked"].every((type) => eventTypes.includes(type)),
    { count: eventTypes.length, sample: eventTypes.filter((type) => type.startsWith("risk") || type.startsWith("simulation") || type.startsWith("scenario")).slice(0, 12) },
  );
  await closeSession(lead, "va-lead");

  // ---------- VA_ENGINEER ----------
  const eng = await loginAs(browser, "va-engineer");
  const engPage = eng.page;
  await engPage.goto(BASE + "/#/projects/" + pid + "/diagram");
  await engPage.getByTestId("asset-card-people-admin").waitFor({ timeout: 90000 });
  await engPage.getByTestId("mode-simulate").click();
  await engPage.getByTestId("simulation-workspace").waitFor({ timeout: 30000 });
  await openSimMenu(engPage);
  const engAutoEnabled = await engPage.getByTestId("sim-auto-generate").isEnabled();
  await closeSimMenu(engPage);
  await engPage.getByTestId("sim-entry-select").selectOption(entryCustomer);
  await engPage.getByTestId("sim-target-select").selectOption(targetDb);
  await engPage.getByTestId("sim-run").click();
  await engPage.getByTestId("log-step-1").waitFor({ timeout: 30000 });
  const engOverlay = await engPage.getByTestId("simulation-overlay").count();
  await engPage.getByTestId("sim-run").click();
  check("va_engineer_simulation_ui", engAutoEnabled && engOverlay === 1, { autoEnabled: engAutoEnabled, overlay: engOverlay });
  await closeSession(eng, "va-engineer");

  // ---------- DEV_INFRA ----------
  const dev = await loginAs(browser, "dev-infra");
  const devPage = dev.page;
  await devPage.goto(BASE + "/#/projects/" + pid + "/diagram");
  await devPage.getByTestId("asset-card-people-admin").waitFor({ timeout: 90000 });
  const devReadonly = await devPage.getByTestId("diagram-readonly").count();
  await devPage.getByTestId("mode-simulate").click();
  await devPage.getByTestId("simulation-workspace").waitFor({ timeout: 30000 });
  await openSimMenu(devPage);
  const devAutoDisabled = await devPage.getByTestId("sim-auto-generate").isDisabled();
  await closeSimMenu(devPage);
  await devPage.getByTestId("sim-entry-select").selectOption(entryCustomer);
  await devPage.getByTestId("sim-target-select").selectOption(targetDb);
  await devPage.getByTestId("sim-run").click();
  await devPage.getByTestId("log-step-1").waitFor({ timeout: 30000 });
  await devPage.getByTestId("sim-run").click();
  await devPage.getByTestId("inspector-toggle").click();
  await devPage.waitForTimeout(300);
  await devPage.getByTestId("asset-card-people-admin").click();
  const devDialog = devPage.getByRole("dialog", { name: "Asset · people-admin" });
  await devDialog.getByTestId("asset-tab-risks").click();
  await devDialog.getByTestId("risk-panel").waitFor({ timeout: 30000 });
  const devAiCount = await devDialog.getByTestId("risk-ai-enrich").count();
  const devReviewCount = await devDialog.getByTestId("risk-review-confirm-PEOPLE-001").count();
  await devDialog.getByRole("button", { name: "Đóng", exact: true }).last().click();
  await devDialog.waitFor({ state: "detached", timeout: 30000 });
  check(
    "dev_infra_readonly_simulation_and_risk_tab",
    devReadonly === 1 && devAutoDisabled && devAiCount === 0 && devReviewCount === 0,
    { readonly: devReadonly, autoDisabled: devAutoDisabled, aiButtons: devAiCount, reviewButtons: devReviewCount },
  );
  await closeSession(dev, "dev-infra");

  // ---------- PLATFORM_ADMIN ----------
  const admin = await loginAs(browser, "sac-admin");
  const adminPage = admin.page;
  const adminToken = await pageToken(adminPage);
  const adminProjects = await api(adminToken, "GET", "/projects");
  const adminRisks = await api(adminToken, "GET", `/projects/${pid}/risks`);
  const adminSim = await api(adminToken, "POST", `/projects/${pid}/simulations/run`, { entry_asset_id: entryCustomer });
  await adminPage.goto(BASE + "/#/projects");
  await adminPage.waitForSelector('[data-testid="forbidden-card"]', { timeout: 90000 });
  const adminForbidden = await adminPage.locator('[data-testid="forbidden-card"]').innerText();
  check(
    "platform_admin_forbidden_m4",
    admin.me.role === "PLATFORM_ADMIN" &&
      adminProjects.status === 403 &&
      adminRisks.status === 403 &&
      adminSim.status === 403 &&
      adminForbidden.includes("403") &&
      adminForbidden.includes("PLATFORM_ADMIN"),
    { statuses: { projects: adminProjects.status, risks: adminRisks.status, simulation: adminSim.status }, forbidden: adminForbidden.replace(/\n/g, " | ").slice(0, 160) },
  );
  await closeSession(admin, "sac-admin");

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
  fs.writeFileSync("/tmp/verify_4_report.json", JSON.stringify(report, null, 2));
  const passed = Object.values(report.checks).filter((item) => item.ok).length;
  const total = Object.keys(report.checks).length;
  console.log(`SUMMARY ${passed}/${total} checks passed`);
}
