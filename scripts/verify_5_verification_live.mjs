import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";

const require = createRequire(process.env.PW_REQUIRE_BASE || "/tmp/pw/node_modules/");
const { chromium } = require("playwright");

const BASE = "http://localhost:18080";
const API = BASE + "/api/v1";
const PASSWORD = "Demo@12345";
const SHOTS = "/tmp/verify_5";
const PYTHON = process.env.SAC_PYTHON || path.resolve(".venv/bin/python");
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

function fingerprintFor(pid, title, rule) {
  return crypto.createHash("sha256").update(`${pid}|${title}|${rule}`).digest("hex");
}

function docxText(docxPath) {
  const script = `import html, re, sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
xml = z.read("word/document.xml").decode("utf-8")
xml = xml.replace("</w:p>", "\\n")
text = html.unescape(re.sub(r"<[^>]+>", "", xml))
print(text)`;
  fs.writeFileSync("/tmp/verify_5_docx_text.py", script);
  return execFileSync(PYTHON, ["/tmp/verify_5_docx_text.py", docxPath], { encoding: "utf-8", maxBuffer: 20 * 1024 * 1024 });
}

function xlsxSummary(xlsxPath) {
  const script = `import json, sys
from openpyxl import load_workbook
wb = load_workbook(sys.argv[1], read_only=True)
out = {"sheets": wb.sheetnames, "sheet3_headers": [], "sheet3_row2": [], "sheet7_headers": [], "sheet7_row2": []}
ws3 = wb["03_Correlated_VA_Findings"]
for row in ws3.iter_rows(min_row=1, max_row=2, values_only=True):
    if not out["sheet3_headers"]:
        out["sheet3_headers"] = list(row)
    else:
        out["sheet3_row2"] = list(row)
if "07_Verification_Residual_Risk" in wb.sheetnames:
    ws7 = wb["07_Verification_Residual_Risk"]
    for row in ws7.iter_rows(min_row=1, max_row=2, values_only=True):
        if not out["sheet7_headers"]:
            out["sheet7_headers"] = list(row)
        else:
            out["sheet7_row2"] = list(row)
print(json.dumps(out, ensure_ascii=False, default=str))`;
  fs.writeFileSync("/tmp/verify_5_xlsx.py", script);
  return JSON.parse(execFileSync(PYTHON, ["/tmp/verify_5_xlsx.py", xlsxPath], { encoding: "utf-8", maxBuffer: 20 * 1024 * 1024 }));
}

const browser = await chromium.launch({ headless: true });
const stamp = Date.now();

// --- Login VA_LEAD + feature flag default false ---
const lead = await loginAs(browser, "va-lead");
const leadToken = await pageToken(lead.page);
check("va_lead_features_cloud_iac_false", lead.me.features?.enable_cloud_iac === false, lead.me.features);
const config = await api(leadToken, "GET", "/config");
check("config_endpoint_v460_flag_false", config.status === 200 && config.data.version === "v4.6.0" && config.data.enable_cloud_iac === false, config.data);
const caps = await api(leadToken, "GET", "/capabilities");
check("capabilities_alias_flag_false", caps.status === 200 && caps.data.features.enable_cloud_iac === false, caps.data.features);

// --- Create project + 2 VA findings via API ---
const created = await api(leadToken, "POST", "/projects", { name: `SAC v4.6.0 Demo xác minh bằng chứng ${stamp}`, ai_policy: "DISABLED", glossary_terms: ["EVIDENCE", "RESIDUAL"] });
const pid = created.data.project_id;
const finding1 = await api(leadToken, "POST", `/projects/${pid}/findings`, {
  fingerprint: fingerprintFor(pid, "Exposed management endpoint", "CVE-2026-7788"),
  jira_tag: "VA-CVE",
  owner_type: "APP",
  owner_team: "Team-Platform",
  severity: "High",
  title: "Exposed management endpoint",
  rule_id: "CVE-2026-7788",
  target_key: "svc-admin",
  evidence_summary: "public admin endpoint exposed",
  recommendation: "restrict management access",
  affected_asset_keys: [],
  status: "OPEN",
  disposition: "MITIGATE",
});
const finding2 = await api(leadToken, "POST", `/projects/${pid}/findings`, {
  fingerprint: fingerprintFor(pid, "Privileged DCSync admin path", "CVE-2026-7789"),
  jira_tag: "VA-CVE",
  owner_type: "APP",
  owner_team: "Team-Identity",
  severity: "Critical",
  title: "Privileged DCSync admin path",
  rule_id: "CVE-2026-7789",
  target_key: "dc-core",
  evidence_summary: "domain admin privileged path",
  recommendation: "upgrade",
  affected_asset_keys: [],
  status: "OPEN",
  disposition: "MITIGATE",
});
step("project_and_findings_created", { pid, f1: finding1.data.finding_id, f2: finding2.data.finding_id });
check("project_and_findings_created_ok", created.status === 201 && finding1.status === 201 && finding2.status === 201);

// Login VA_ENGINEER / DEV_INFRA early and add project memberships.
const eng = await loginAs(browser, "va-engineer");
const dev = await loginAs(browser, "dev-infra");
const engToken = await pageToken(eng.page);
const devToken = await pageToken(dev.page);
const memberEng = await api(leadToken, "POST", `/projects/${pid}/members`, { user_subject: eng.me.subject, role: "VA_ENGINEER" });
const memberDev = await api(leadToken, "POST", `/projects/${pid}/members`, { user_subject: dev.me.subject, role: "DEV_INFRA" });
step("members_added", { eng: memberEng.status, dev: memberDev.status });

// --- DiagramStudio feature flag: Cloud/IaC hidden, 5 modes remain ---
await lead.page.goto(`${BASE}/#/projects/${pid}/diagram`, { waitUntil: "domcontentloaded" });
await lead.page.waitForSelector('[data-testid="diagram-header"]');
const cloudTabCount = await lead.page.getByTestId("mode-cloud").count();
const networkTabCount = await lead.page.getByTestId("mode-network").count();
const cloudInputCount = await lead.page.getByTestId("cloud-files-input").count();
const modeButtons = await lead.page.locator('[data-testid^="mode-"]').allInnerTexts();
check("cloud_tab_hidden_by_default", cloudTabCount === 0 && networkTabCount === 1 && cloudInputCount === 0, { cloudTabCount, networkTabCount, cloudInputCount, modeButtons });
await lead.page.screenshot({ path: path.join(SHOTS, "01-cloud-hidden-default.png") });

// --- UI verification form: create SEGMENTATION overlay for finding1 ---
await lead.page.goto(`${BASE}/#/projects/${pid}/verifications`, { waitUntil: "domcontentloaded" });
await lead.page.waitForSelector('[data-testid="verifications-page"]');
await lead.page.waitForSelector('[data-testid="verification-form"]');
await lead.page.selectOption('[data-testid="verification-va-finding-select"]', finding1.data.finding_id);
await lead.page.selectOption('[data-testid="verification-original-severity"]', "HIGH");
await lead.page.selectOption('[data-testid="verification-status"]', "MITIGATED_BY_CONTROL");
await lead.page.selectOption('[data-testid="verification-control"]', "SEGMENTATION");
await lead.page.fill('[data-testid="verification-evidence-note"]', "Management VLAN segmented and verified by firewall audit");
await lead.page.fill('[data-testid="verification-evidence-ref"]', "NET-SEG-2026-01");
await lead.page.click('[data-testid="verification-submit"]');
await lead.page.waitForSelector('[data-testid="verifications-table"]');
await lead.page.waitForFunction(() => document.body.innerText.includes("Management VLAN segmented and verified by firewall audit"));
const pageText = await lead.page.getByTestId("verifications-page").innerText();
check("ui_verification_three_layers", pageText.includes("MITIGATED_BY_CONTROL") && pageText.includes("SEGMENTATION") && pageText.includes("LOW") && pageText.includes("ISOLATED") && pageText.includes("Management VLAN segmented"), pageText.slice(0, 500));
await lead.page.screenshot({ path: path.join(SHOTS, "02-verifications-ui.png") });

// --- Validation 422 + API create second overlay with lateral warning ---
const badEvidence = await api(leadToken, "POST", `/projects/${pid}/verifications`, {
  source_domain: "VA",
  finding_ref_id: finding1.data.finding_id,
  original_severity: "HIGH",
  verification_status: "MITIGATED_BY_CONTROL",
  compensating_control_type: "WAF",
  evidence_note: "   ",
});
const badControl = await api(leadToken, "POST", `/projects/${pid}/verifications`, {
  source_domain: "VA",
  finding_ref_id: finding1.data.finding_id,
  original_severity: "HIGH",
  verification_status: "MITIGATED_BY_CONTROL",
  evidence_note: "missing control",
});
const badFalsePositive = await api(leadToken, "POST", `/projects/${pid}/verifications`, {
  source_domain: "VA",
  finding_ref_id: finding1.data.finding_id,
  original_severity: "HIGH",
  verification_status: "FALSE_POSITIVE",
  evidence_note: "",
});
check("validation_422_missing_evidence_control", badEvidence.status === 422 && badControl.status === 422 && badFalsePositive.status === 422, { badEvidence: badEvidence.status, badControl: badControl.status, badFalsePositive: badFalsePositive.status });

const lateral = await api(leadToken, "POST", `/projects/${pid}/verifications`, {
  source_domain: "VA",
  finding_ref_id: finding2.data.finding_id,
  original_severity: "CRITICAL",
  verification_status: "MITIGATED_BY_CONTROL",
  compensating_control_type: "WAF",
  evidence_note: "WAF rule 942100 blocks public exploit, but privileged lateral path remains",
  evidence_ref: "SEC-42",
  finding_context: { is_privileged_or_critical_lateral: true },
});
check("engine_lateral_warning_and_residual", lateral.status === 201 && lateral.data.residual_severity === "CRITICAL" && lateral.data.effective_exposure === "FILTERED_INTERNAL" && lateral.data.lateral_movement_warning === true, lateral.data);
const listAfter = await api(leadToken, "GET", `/projects/${pid}/verifications`);
const summary = await api(leadToken, "GET", `/projects/${pid}/verifications/summary`);
check("list_and_summary_after_overlays", listAfter.status === 200 && listAfter.data.length === 2 && summary.data.total === 2 && summary.data.lateral_movement_warnings === 1, { list: listAfter.data.length, summary: summary.data });

// --- Word preview API + Word/Excel downloads 3 layers ---
const preview = await api(leadToken, "GET", `/projects/${pid}/reports/word/preview`);
const vaRows = preview.data.va_findings?.APP ?? [];
const f1Row = vaRows.find((row) => row.finding_id === finding1.data.finding_id);
const f2Row = vaRows.find((row) => row.finding_id === finding2.data.finding_id);
check(
  "word_preview_three_layers",
  preview.status === 200 &&
    preview.data.verifications?.length === 2 &&
    f1Row?.original_severity === "HIGH" &&
    f1Row?.verification_status === "MITIGATED_BY_CONTROL" &&
    f1Row?.residual_severity === "LOW" &&
    f1Row?.effective_exposure === "ISOLATED" &&
    f2Row?.lateral_movement_warning === true,
  { verifications: preview.data.verifications?.length, f1: f1Row && { original: f1Row.original_severity, status: f1Row.verification_status, residual: f1Row.residual_severity, exposure: f1Row.effective_exposure }, f2: f2Row && { residual: f2Row.residual_severity, warning: f2Row.lateral_movement_warning } },
);

const word = await api(leadToken, "POST", `/projects/${pid}/reports/word`);
const docxPath = path.join(SHOTS, "verification-3-layer.docx");
fs.writeFileSync(docxPath, word.data);
const wordText = docxText(docxPath);
check(
  "word_export_three_layers",
  word.status === 200 &&
    wordText.includes("10. Xác minh bằng chứng & Rủi ro tồn dư (3 lớp)") &&
    wordText.includes("MITIGATED_BY_CONTROL") &&
    wordText.includes("SEGMENTATION") &&
    wordText.includes("NET-SEG-2026-01") &&
    wordText.includes("ISOLATED") &&
    wordText.includes("lateral_movement_warning"),
  { size: word.data.length, hasSection10: wordText.includes("10. Xác minh bằng chứng"), hasEvidence: wordText.includes("NET-SEG-2026-01") },
);

const excel = await api(leadToken, "POST", `/projects/${pid}/reports/excel`);
const xlsxPath = path.join(SHOTS, "verification-3-layer.xlsx");
fs.writeFileSync(xlsxPath, excel.data);
const xlsx = xlsxSummary(xlsxPath);
const s3Headers = xlsx.sheet3_headers;
const s3Map = Object.fromEntries(s3Headers.map((h, i) => [h, xlsx.sheet3_row2[i]]));
const s7Map = Object.fromEntries(xlsx.sheet7_headers.map((h, i) => [h, xlsx.sheet7_row2[i]]));
check(
  "excel_export_three_layers",
  excel.status === 200 &&
    xlsx.sheets.includes("07_Verification_Residual_Risk") &&
    s3Headers.includes("Original Severity") &&
    s3Headers.includes("Residual Severity") &&
    s7Map["Verification Status"] === "MITIGATED_BY_CONTROL" &&
    s7Map["Residual Severity"] === "LOW" &&
    s7Map["Effective Exposure"] === "ISOLATED",
  { sheets: xlsx.sheets, sheet3Headers: s3Headers, sheet7Row2: s7Map, sheet3Residual: s3Map["Residual Severity"] },
);

// --- Word preview modal in UI shows section 10 ---
await lead.page.goto(`${BASE}/#/projects/${pid}/kpi`, { waitUntil: "domcontentloaded" });
await lead.page.waitForSelector('[data-testid="kpi-export-menu"]');
await lead.page.click('[data-testid="kpi-export-menu"]');
await lead.page.click('[data-testid="kpi-export-word"]');
const dialog = lead.page.getByRole("dialog", { name: "Word Report Preview (.docx)" });
await dialog.waitFor();
await dialog.getByTestId("word-page").waitFor();
await dialog.getByTestId("word-section-10").waitFor();
const section10Text = await dialog.getByTestId("word-section-10").innerText();
check("word_preview_ui_section10", section10Text.includes("3 lớp rủi ro") && section10Text.includes("MITIGATED_BY_CONTROL") && section10Text.includes("NET-SEG-2026-01") && section10Text.includes("ISOLATED"), section10Text.slice(0, 400));
await lead.page.screenshot({ path: path.join(SHOTS, "03-word-preview-3-layer.png") });
await lead.page.keyboard.press("Escape");

// --- RBAC live: VA_ENGINEER, DEV_INFRA, PLATFORM_ADMIN ---
const engPost = await api(engToken, "POST", `/projects/${pid}/verifications`, {
  source_domain: "NETWORK",
  finding_ref_id: "NET-LIVE-1",
  original_severity: "HIGH",
  verification_status: "MITIGATED_BY_CONTROL",
  compensating_control_type: "SEGMENTATION",
  evidence_note: "Network segmentation verified",
});
check("va_engineer_can_record", engPost.status === 201 && engPost.data.residual_severity === "LOW" && engPost.data.effective_exposure === "ISOLATED" && engPost.data.lateral_movement_warning === false, engPost.data);

const devGet = await api(devToken, "GET", `/projects/${pid}/verifications`);
const devPost = await api(devToken, "POST", `/projects/${pid}/verifications`, {
  source_domain: "NETWORK",
  finding_ref_id: "DEV-1",
  original_severity: "HIGH",
  verification_status: "CONFIRMED",
});
await dev.page.goto(`${BASE}/#/projects/${pid}/verifications`, { waitUntil: "domcontentloaded" });
await dev.page.waitForSelector('[data-testid="verifications-page"]');
const devReadonly = await dev.page.getByTestId("verification-readonly-note").count();
const devForm = await dev.page.getByTestId("verification-form").count();
check("dev_infra_readonly", devGet.status === 200 && devPost.status === 403 && devReadonly === 1 && devForm === 0, { get: devGet.status, post: devPost.status, devReadonly, devForm });
await dev.page.screenshot({ path: path.join(SHOTS, "04-dev-readonly.png") });

const admin = await loginAs(browser, "sac-admin");
const adminToken = await pageToken(admin.page);
const adminGet = await api(adminToken, "GET", `/projects/${pid}/verifications`);
const adminPost = await api(adminToken, "POST", `/projects/${pid}/verifications`, { source_domain: "VA", finding_ref_id: "ADMIN", original_severity: "HIGH", verification_status: "CONFIRMED" });
check("platform_admin_forbidden", adminGet.status === 403 && adminPost.status === 403, { get: adminGet.status, post: adminPost.status });

// --- Audit events + delete flow ---
const audit = await api(leadToken, "GET", "/audit/events?limit=200");
const auditTypes = new Set((audit.data.events || audit.data || []).map((event) => event.event_type || event.event?.event_type));
const netOverlay = listAfter.data.length === 2 ? null : null;
const list3 = await api(leadToken, "GET", `/projects/${pid}/verifications`);
const networkRow = list3.data.find((row) => row.finding_ref_id === "NET-LIVE-1");
const deleted = networkRow ? await api(leadToken, "DELETE", `/projects/${pid}/verifications/${networkRow.id}`) : { status: 0 };
const auditAfter = await api(leadToken, "GET", "/audit/events?limit=200");
const auditTypesAfter = new Set((auditAfter.data.events || auditAfter.data || []).map((event) => event.event_type || event.event?.event_type));
check("audit_verification_events_and_delete", deleted.status === 204 && (auditTypesAfter.has("verification.recorded") || auditTypes.has("verification.recorded")) && auditTypesAfter.has("verification.deleted"), { deleted: deleted.status, auditTypes: [...auditTypesAfter].filter((t) => String(t).startsWith("verification.")) });

// --- Final list still has 2 VA overlays for preview ---
const finalList = await api(leadToken, "GET", `/projects/${pid}/verifications`);
check("final_demo_overlays_ready", finalList.status === 200 && finalList.data.length === 2, { count: finalList.data.length, project_id: pid });

await closeSession(lead, "va-lead");
await closeSession(eng, "va-engineer");
await closeSession(dev, "dev-infra");
await closeSession(admin, "sac-admin");
await browser.close();

check("zero_console_errors", report.consoleErrors.length === 0, report.consoleErrors);
check("zero_page_errors", report.pageErrors.length === 0, report.pageErrors);
check("zero_csp_violations", report.cspViolations.length === 0, report.cspViolations);
check("zero_external_requests", report.externalRequests.length === 0, report.externalRequests);
const failedNonAborted = report.failedRequests.filter((item) => !(item.failure === "net::ERR_ABORTED" && item.url.includes("/drawio/")));
check("zero_failed_requests", failedNonAborted.length === 0, failedNonAborted);
check("zero_http_error_responses", report.badResponses.length === 0, report.badResponses);

const passed = Object.values(report.checks).filter((c) => c.ok).length;
const total = Object.keys(report.checks).length;
report.summary = { passed, total, failed: Object.entries(report.checks).filter(([, c]) => !c.ok).map(([k]) => k), project_id: pid };
fs.writeFileSync("/tmp/verify_5_report.json", JSON.stringify(report, null, 2));
console.log("SUMMARY", JSON.stringify(report.summary));
if (passed !== total) process.exitCode = 1;
