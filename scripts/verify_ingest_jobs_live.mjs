import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execSync } from "node:child_process";
import { createRequire } from "node:module";

const require = createRequire(process.env.PW_REQUIRE_BASE || "/tmp/pw/node_modules/");
const { chromium } = require("playwright");

const BASE = "http://localhost:18080";
const API = BASE + "/api/v1";
const PASSWORD = "Demo@12345";
const SHOTS = "/tmp/verify_ingest_jobs";
fs.mkdirSync(SHOTS, { recursive: true });
const FILES = [
  process.env.VA_DEMO_FILE_1 || path.join(os.homedir(), ".capy/files/file_01MAV7AVZF3CD5XD1TCBQZ9TD9/TEST_LOCAl_qkuxes.nessus"),
  process.env.VA_DEMO_FILE_2 || path.join(os.homedir(), ".capy/files/file_01MAV7F4CRYP355HAC5A2AYTFM/TEST_rqkwr5.nessus"),
];
const LARGE_FILE = process.env.VA_LARGE_FILE || "/tmp/large_va_ingest.nessus";
if (!fs.existsSync(LARGE_FILE) || fs.statSync(LARGE_FILE).size < 20_000_000) {
  const parts = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<NessusClientData_v2 xmlns:cm="http://www.nessus.org/cm">',
    '<Report name="Large Background Demo">',
  ];
  const pad = "x".repeat(160);
  for (let h = 0; h < 60; h += 1) {
    const ip = `10.50.${h}.1`;
    parts.push(`<ReportHost name="${ip}"><HostProperties><tag name="host-ip">${ip}</tag></HostProperties>`);
    for (let i = 0; i < 2000; i += 1) {
      const n = h * 2000 + i;
      const cid = n.toString(16).padStart(12, "0");
      parts.push(
        `<ReportItem pluginID="21157" pluginName="Unix Compliance Checks" severity="0" port="0" protocol="tcp"><cm:compliance-check-name>Bulk PASSED ${h}-${i}</cm:compliance-check-name><cm:compliance-check-id>${cid}</cm:compliance-check-id><cm:compliance-result>PASSED</cm:compliance-result><plugin_output>${pad}</plugin_output></ReportItem>`,
      );
    }
    parts.push("</ReportHost>");
  }
  parts.push("</Report></NessusClientData_v2>");
  fs.writeFileSync(LARGE_FILE, parts.join("\n"), "utf8");
}
const LARGE_SIZE = fs.statSync(LARGE_FILE).size;
const report = {
  checks: {},
  consoleErrors: [],
  pageErrors: [],
  csp: [],
  external: [],
  failed: [],
  bad: [],
  ingestRequests: [],
  apiRequests: [],
};
function check(name, ok, detail) {
  report.checks[name] = { ok: Boolean(ok), detail };
  console.log(ok ? "PASS" : "FAIL", name, detail ?? "");
  if (!ok) process.exitCode = 1;
}
function attach(page) {
  page.on("console", (m) => {
    if (m.type() === "error") report.consoleErrors.push(m.text());
  });
  page.on("pageerror", (e) => report.pageErrors.push(e.message));
  page.on("request", (r) => {
    try {
      const u = new URL(r.url());
      if (!["localhost", "127.0.0.1"].includes(u.hostname)) report.external.push(r.url());
    } catch {}
    if (r.url().includes("/ingest/va")) {
      report.ingestRequests.push({ url: r.url(), method: r.method(), contentType: r.headers()["content-type"] || "" });
    }
    if (r.url().includes("/api/v1/projects/")) {
      const u = new URL(r.url());
      report.apiRequests.push({ method: r.method(), path: u.pathname });
    }
  });
  page.on("requestfailed", (r) => {
    const err = r.failure()?.errorText || "";
    if (r.url().includes("/drawio/") && err.includes("ERR_ABORTED")) return;
    report.failed.push({ url: r.url(), err });
  });
  page.on("response", (r) => {
    if (r.status() >= 400) report.bad.push({ url: r.url(), status: r.status() });
  });
}
async function login(browser) {
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  await context.addInitScript(() => {
    window.__csp = [];
    document.addEventListener("securitypolicyviolation", (e) =>
      window.__csp.push({ blockedURI: e.blockedURI, violatedDirective: e.violatedDirective }),
    );
  });
  const page = await context.newPage();
  page.setDefaultTimeout(60000);
  attach(page);
  await page.goto(BASE + "/", { waitUntil: "domcontentloaded" });
  await page.getByRole("button", { name: "Đăng nhập bằng Keycloak" }).click();
  await page.waitForURL(/\/realms\/sac-tm\/protocol\/openid-connect\/auth/, { timeout: 150000 });
  await page.fill("#username", "va-lead");
  await page.fill("#password", PASSWORD);
  await page.click("#kc-login");
  await page.waitForURL((url) => url.origin === BASE && !url.pathname.startsWith("/realms"), { timeout: 150000 });
  await page.waitForSelector('[data-testid="user-menu-button"]', { timeout: 150000 });
  const token = await page.evaluate(() => JSON.parse(sessionStorage.getItem("vaa.auth.tokens") || "null").access_token);
  return { context, page, token };
}
async function api(token, method, apiPath, body) {
  const headers = { Authorization: "Bearer " + token };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(API + apiPath, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
  const ct = res.headers.get("content-type") || "";
  const data = ct.includes("application/json") ? await res.json().catch(() => null) : await res.text();
  return { status: res.status, data };
}
async function waitUntil(fn, timeout = 60000, interval = 300) {
  const start = Date.now();
  while (Date.now() - start < timeout) {
    if (await fn()) return true;
    await new Promise((r) => setTimeout(r, interval));
  }
  return false;
}
async function waitToastsGone(page, timeout = 8000) {
  await waitUntil(async () => (await page.locator(".toast-item").count()) === 0, timeout, 250);
}
async function waitJob(token, pid, jobId, statuses, timeout = 180000) {
  let last = null;
  const ok = await waitUntil(async () => {
    const res = await api(token, "GET", `/projects/${pid}/ingest/va/jobs/${jobId}`);
    if (res.status === 200) {
      last = res.data;
      if (statuses.includes(res.data.status)) return true;
    }
    return false;
  }, timeout, 500);
  return { ok, job: last };
}
async function openDiagram(page, pid) {
  await page.goto(BASE + "/#/projects/" + pid + "/diagram");
  await page.getByRole("heading", { name: "Sơ đồ & Đầu vào" }).waitFor({ timeout: 90000 });
  await page.getByTestId("mode-draw").click();
  const inspectorToggle = page.getByTestId("inspector-toggle");
  if ((await inspectorToggle.getAttribute("aria-pressed")) === "false") {
    await inspectorToggle.click();
  }
  await page.waitForSelector('[data-testid="drawio-frame"][data-ready="true"]', { timeout: 150000 });
  await page.getByTestId("inspector-tab-ingest").click();
  await page.getByTestId("va-csv-input").waitFor({ timeout: 30000 });
}
async function startLargeJob(page, token, pid) {
  await openDiagram(page, pid);
  await page.getByTestId("va-csv-input").setInputFiles(LARGE_FILE);
  await page.getByTestId("va-file-list").waitFor({ timeout: 30000 });
  const respPromise = page.waitForResponse(
    (r) => r.url().endsWith(`/projects/${pid}/ingest/va/jobs`) && r.request().method() === "POST",
    { timeout: 120000 },
  );
  await page.getByTestId("va-ingest-button").click();
  const resp = await respPromise;
  const job = await resp.json();
  return { resp, job };
}
function backendTempEntries() {
  try {
    return execSync(
      "docker compose -f deploy/docker-compose.yml --env-file deploy/.env exec -T backend sh -lc 'ls -A /tmp/sac_va_ingest 2>/dev/null || true'",
      { cwd: process.cwd(), encoding: "utf8", timeout: 20000 },
    ).trim();
  } catch (err) {
    return `ERR:${err.message}`;
  }
}

const CHROME_PATH = process.env.CHROME_PATH || path.join(os.homedir(), ".cache/ms-playwright/chromium-1260/chrome-linux64/chrome");
const browser = await chromium.launch({ headless: true, executablePath: CHROME_PATH, args: ["--no-sandbox"] });
const stamp = Date.now();
try {
  const { context, page, token } = await login(browser);
  const projectName = "Ingest Jobs Demo " + stamp;
  await page.goto(BASE + "/#/projects");
  await page.getByRole("button", { name: "Tạo dự án" }).first().click();
  const dialog = page.getByRole("dialog");
  await dialog.locator('[data-testid="project-name-input"]').fill(projectName);
  await dialog.getByRole("button", { name: "Tạo dự án" }).click();
  await page.waitForURL(/#\/projects\/[0-9a-f-]+\/diagram/, { timeout: 90000 });
  await page.getByRole("heading", { name: "Sơ đồ & Đầu vào" }).waitFor({ timeout: 90000 });
  const pid = new URL(page.url()).hash.split("/")[2];
  console.log("PROJECT", pid, projectName);

  const assets = [
    {
      asset_key: "host-ubuntu",
      owner_team: "Team-Infra",
      zone: "APP",
      selectors: { component_type: "vm_host", ips: ["100.126.196.30"] },
      exposure_flags: { is_public_ingress: true },
    },
    { asset_key: "qwen2api", owner_team: "Team-AI", zone: "APP", selectors: { component_type: "service_api", fqdns: ["qwen2api.docker.container"] } },
    { asset_key: "host-local", owner_team: "Team-Infra", zone: "APP", selectors: { component_type: "vm_host", ips: ["127.0.0.1"] } },
  ];
  for (const asset of assets) {
    const res = await api(token, "POST", `/projects/${pid}/assets`, asset);
    if (res.status !== 201) throw new Error("asset create failed " + JSON.stringify(res));
  }

  const baselinePosture = await api(token, "POST", `/projects/${pid}/simulations/posture-check`);
  const baselineConfidence = baselinePosture.data?.confidence;
  check(
    "baseline_posture_confidence_cap_zero_flows",
    baselinePosture.status === 200 &&
      baselineConfidence?.score <= 65 &&
      baselineConfidence?.components?.flow_verification_cap?.flows === 0 &&
      baselineConfidence?.components?.flow_verification_cap?.penalty > 0 &&
      baselineConfidence?.reasons?.some((r) => r.includes("chưa có luồng") && r.includes("65%")),
    { status: baselinePosture.status, score: baselineConfidence?.score, cap: baselineConfidence?.components?.flow_verification_cap, reasons: baselineConfidence?.reasons },
  );

  await openDiagram(page, pid);
  const accept = await page.getByTestId("va-csv-input").getAttribute("accept");
  const multiple = await page.getByTestId("va-csv-input").getAttribute("multiple");
  check(
    "va_dropzone_multi_file_accept",
    accept.includes(".nessus") && accept.includes(".csv") && accept.includes(".xml") && multiple !== null,
    { accept, multiple },
  );

  await page.getByTestId("va-csv-input").setInputFiles(FILES);
  await page.getByTestId("va-file-list").waitFor({ timeout: 30000 });
  const listText = await page.getByTestId("va-file-list").innerText();
  const totalText = await page.getByTestId("va-files-total-size").innerText();
  check(
    "va_multi_file_list_and_total_size",
    listText.includes("2 file") &&
      listText.includes("TEST_LOCAl_qkuxes.nessus") &&
      listText.includes("TEST_rqkwr5.nessus") &&
      totalText.includes("Tổng: 4 MB"),
    { listText: listText.replace(/\n/g, " | "), totalText },
  );

  await page.getByTestId("va-file-remove-1").click();
  const afterRemove = await page.getByTestId("va-file-list").innerText();
  await page.getByTestId("va-csv-input").setInputFiles(FILES);
  const afterReadd = await page.getByTestId("va-file-list").innerText();
  check(
    "va_multi_file_remove_and_readd",
    afterRemove.includes("1 file") && !afterRemove.includes("TEST_rqkwr5.nessus") && afterReadd.includes("2 file") && afterReadd.includes("TEST_rqkwr5.nessus"),
    { afterRemove: afterRemove.replace(/\n/g, " | "), afterReadd: afterReadd.replace(/\n/g, " | ") },
  );

  const job1RespPromise = page.waitForResponse(
    (r) => r.url().endsWith(`/projects/${pid}/ingest/va/jobs`) && r.request().method() === "POST",
    { timeout: 120000 },
  );
  await page.getByTestId("va-ingest-button").click();
  const job1Resp = await job1RespPromise;
  const job1Created = await job1Resp.json();
  check(
    "multi_file_job_returns_202",
    job1Resp.status() === 202 &&
      job1Created?.job_id &&
      job1Created?.files_total === 2 &&
      job1Created?.bytes_total === 4195557 &&
      ["QUEUED", "RUNNING"].includes(job1Created?.status),
    { status: job1Resp.status(), job: job1Created },
  );

  await page.goto(BASE + "/#/projects/" + pid + "/findings");
  await page.getByRole("heading", { name: "Findings" }).waitFor({ timeout: 60000 });
  const vaTab = page.getByRole("tab", { name: /VA-CVE/ });
  const compTab = page.getByRole("tab", { name: /Compliance/ });
  await vaTab.waitFor({ timeout: 30000 });
  const findingsAutoUpdated = await waitUntil(
    async () => (await vaTab.innerText()).includes("1") && (await compTab.innerText()).includes("112"),
    90000,
    300,
  );
  const vaTabText = await vaTab.innerText();
  const compTabText = await compTab.innerText();
  check("findings_auto_refresh_after_job", findingsAutoUpdated && vaTabText.includes("1") && compTabText.includes("112"), { vaTabText, compTabText });

  const job1Wait = await waitJob(token, pid, job1Created.job_id, ["COMPLETED", "FAILED", "CANCELLED"], 90000);
  const job1 = job1Wait.job;
  check(
    "multi_file_job_completed_counts",
    job1Wait.ok &&
      job1?.status === "COMPLETED" &&
      job1?.records_processed === 164 &&
      job1?.findings_created === 113 &&
      job1?.findings_updated === 0 &&
      job1?.compliance_processed === 163 &&
      job1?.unmapped_groups === 0 &&
      job1?.files_done === 2 &&
      job1?.files_total === 2 &&
      job1?.error_message === null,
    job1,
  );

  const jobsList = await api(token, "GET", `/projects/${pid}/ingest/va/jobs?limit=10`);
  check(
    "jobs_list_and_detail_api",
    jobsList.status === 200 &&
      Array.isArray(jobsList.data) &&
      jobsList.data.length >= 1 &&
      jobsList.data[0].job_id === job1Created.job_id &&
      jobsList.data[0].status === "COMPLETED" &&
      jobsList.data[0].records_processed === 164,
    { status: jobsList.status, count: jobsList.data?.length, first: jobsList.data?.[0] },
  );

  const widgetCompleted = await waitUntil(async () => {
    if ((await page.getByTestId("ingest-progress-widget").count()) === 0) return false;
    const text = await page.getByTestId("ingest-progress-widget").innerText();
    return text.includes("Đã nạp VA") && text.includes("Hoàn tất · 164 bản ghi · +113 finding");
  }, 30000, 300);
  const widgetCompletedText = (await page.getByTestId("ingest-progress-widget").count()) > 0
    ? await page.getByTestId("ingest-progress-widget").innerText()
    : "";
  const toastCompleted = await waitUntil(
    async () => (await page.locator(".toast-item").allInnerTexts()).some((t) => t.includes("Nạp VA hoàn tất") && t.includes("164 bản ghi") && t.includes("+113 finding mới")),
    10000,
    150,
  );
  const toastText = (await page.locator(".toast-item").allInnerTexts()).join(" | ");
  check(
    "widget_and_toast_completed_on_findings",
    widgetCompleted && widgetCompletedText.includes("100%") && toastCompleted,
    { widget: widgetCompletedText.replace(/\n/g, " | "), toast: toastText },
  );

  await openDiagram(page, pid);
  const summaryText = await page.getByTestId("ingest-va-summary").innerText();
  check(
    "inspector_summary_shows_job_result",
    summaryText.includes("164 bản ghi") &&
      summaryText.includes("+113 finding mới") &&
      summaryText.includes("Compliance: 163 bản ghi") &&
      summaryText.includes("0 nhóm unmapped") &&
      summaryText.includes("2/2 file"),
    { summary: summaryText.replace(/\n/g, " | ") },
  );
  await page.goto(BASE + "/#/projects/" + pid + "/findings");
  await page.getByRole("heading", { name: "Findings" }).waitFor({ timeout: 60000 });
  await page.getByTestId("ingest-widget-dismiss").click();
  await waitUntil(async () => (await page.getByTestId("ingest-progress-widget").count()) === 0, 5000, 100);

  await compTab.click();
  await page.waitForTimeout(400);
  const compTableText = await page.locator("table").first().innerText().catch(() => "");
  await vaTab.click();
  await page.waitForTimeout(400);
  const vaTableText = await page.locator("table").first().innerText().catch(() => "");
  check(
    "findings_tabs_show_ingested_rows",
    compTableText.includes("Checklist cấu hình an toàn máy chủ Ubuntu") &&
      vaTableText.includes("SSL Certificate Cannot Be Trusted") &&
      vaTableText.includes("host-local"),
    { complianceHasTitle: compTableText.includes("Checklist cấu hình an toàn máy chủ Ubuntu"), vaHasTitle: vaTableText.includes("SSL Certificate Cannot Be Trusted") },
  );

  const findingsRes = await api(token, "GET", `/projects/${pid}/findings`);
  const findings = findingsRes.data || [];
  const vaFindings = findings.filter((f) => f.jira_tag === "VA-CVE");
  const complianceFindings = findings.filter((f) => f.jira_tag === "COMPLIANCE");
  const statusCounts = findings.reduce((acc, f) => { acc[f.status] = (acc[f.status] || 0) + 1; return acc; }, {});
  const sevCounts = findings.reduce((acc, f) => { acc[f.severity] = (acc[f.severity] || 0) + 1; return acc; }, {});
  const vaFinding = vaFindings[0];
  check(
    "findings_api_separated_counts",
    findingsRes.status === 200 &&
      findings.length === 113 &&
      vaFindings.length === 1 &&
      complianceFindings.length === 112 &&
      statusCounts.OPEN === 92 &&
      statusCounts.NEEDS_CHECK === 21 &&
      !statusCounts.PASSED &&
      sevCounts.High === 91 &&
      sevCounts.Medium === 1 &&
      sevCounts.Low === 21 &&
      vaFinding?.rule_id === "NESSUS-51192" &&
      vaFinding?.affected_asset_keys?.includes("host-local") &&
      vaFinding?.va_metadata?.cvss3_base_score === 6.5 &&
      vaFinding?.va_metadata?.attack_vector === "N" &&
      vaFinding?.va_metadata?.privileges_required === "N",
    { count: findings.length, va: vaFindings.length, compliance: complianceFindings.length, statusCounts, sevCounts, vaFinding: vaFinding ? { rule: vaFinding.rule_id, assets: vaFinding.affected_asset_keys, metadata: vaFinding.va_metadata } : null },
  );

  const assetsRes = await api(token, "GET", `/projects/${pid}/assets`);
  const assetByKey = Object.fromEntries((assetsRes.data || []).map((a) => [a.asset_key, a]));
  const ubuntu = assetByKey["host-ubuntu"];
  const local = assetByKey["host-local"];
  const ubuntuSources = ubuntu?.selectors?._flag_sources || {};
  const localSources = local?.selectors?._flag_sources || {};
  check(
    "verified_ingest_flags_updated",
    assetsRes.status === 200 &&
      ubuntu?.exposure_flags?.is_public_ingress === true &&
      ubuntu?.exposure_flags?.runs_as_root_or_privileged === true &&
      ubuntu?.exposure_flags?.has_host_firewall === false &&
      ubuntu?.exposure_flags?.endpoint_edr === false &&
      ubuntu?.exposure_flags?.has_weak_tls_or_cleartext === false &&
      ubuntuSources.is_public_ingress === "MANUAL" &&
      ubuntuSources.runs_as_root_or_privileged === "VERIFIED_INGEST" &&
      ubuntuSources.has_host_firewall === "VERIFIED_INGEST" &&
      ubuntuSources.endpoint_edr === "VERIFIED_INGEST" &&
      ubuntuSources.has_weak_tls_or_cleartext === "VERIFIED_INGEST" &&
      local?.exposure_flags?.has_weak_tls_or_cleartext === true &&
      localSources.has_weak_tls_or_cleartext === "VERIFIED_INGEST",
    { ubuntuFlags: ubuntu?.exposure_flags, ubuntuSources, localFlags: local?.exposure_flags, localSources },
  );

  const unmapped = await api(token, "GET", `/projects/${pid}/unmapped`);
  check("no_unmapped_after_multi_file_job", unmapped.status === 200 && (unmapped.data || []).length === 0, { count: (unmapped.data || []).length });

  const kpiRes = await api(token, "GET", `/projects/${pid}/kpi`);
  const kpi = kpiRes.data?.findings;
  check(
    "kpi_api_separated_counts",
    kpiRes.status === 200 &&
      kpi?.total === 113 &&
      kpi?.va_cve?.total === 1 &&
      kpi?.compliance?.total === 112 &&
      kpi?.compliance?.needs_check === 21 &&
      kpi?.compliance?.by_severity?.High === 91 &&
      kpi?.compliance?.by_severity?.Low === 21 &&
      kpi?.by_jira_tag?.["VA-CVE"] === 1 &&
      kpi?.by_jira_tag?.COMPLIANCE === 112,
    kpi ? { total: kpi.total, va: kpi.va_cve, compliance: kpi.compliance, byJiraTag: kpi.by_jira_tag } : null,
  );

  const postureRes = await api(token, "POST", `/projects/${pid}/simulations/posture-check`);
  const posture = postureRes.data;
  const confidence = posture?.confidence;
  const flagEvidence = confidence?.components?.flag_evidence;
  const cap = confidence?.components?.flow_verification_cap;
  check(
    "posture_confidence_cap_after_ingest",
    postureRes.status === 200 &&
      confidence?.score <= 65 &&
      cap?.flows === 0 &&
      cap?.penalty > 0 &&
      confidence?.reasons?.some((r) => r.includes("chưa có luồng") && r.includes("65%")) &&
      flagEvidence?.verified === 5 &&
      flagEvidence?.total === 6 &&
      flagEvidence?.penalty === 3,
    { score: confidence?.score, cap, flagEvidence, reasons: confidence?.reasons },
  );

  await openDiagram(page, pid);
  await page.getByTestId("mode-simulate").click();
  await page.getByTestId("sim-posture-check").click();
  await page.getByTestId("posture-suite-drawer").waitFor({ timeout: 60000 });
  await page.getByTestId("posture-confidence-score").waitFor({ timeout: 60000 });
  const drawerScore = await page.getByTestId("posture-confidence-score").innerText();
  const drawerReasons = await page.getByTestId("posture-confidence-reasons").innerText();
  const drawerVerified = await page.getByTestId("posture-verified-ingest").innerText();
  const drawerText = await page.getByTestId("posture-suite-drawer").innerText();
  check(
    "posture_drawer_vietnamese_label_and_cap",
    drawerScore.trim() === "65%" &&
      drawerReasons.includes("chưa có luồng") &&
      drawerReasons.includes("65%") &&
      drawerVerified.includes("Đã xác thực từ Ingest") &&
      drawerVerified.includes("5/6") &&
      !drawerText.includes("VERIFIED_INGEST"),
    { drawerScore, drawerReasons: drawerReasons.replace(/\n/g, " | "), drawerVerified: drawerVerified.replace(/\n/g, " | ") },
  );
  await page.getByRole("button", { name: "Đóng", exact: true }).last().click();
  await waitUntil(async () => (await page.getByTestId("posture-suite-drawer").count()) === 0, 10000, 200);

  const audit1 = await api(token, "GET", `/audit/events?limit=1000&project_id=${pid}`);
  const auditEvents1 = audit1.status === 200 ? (audit1.data?.events || []) : [];
  const queuedEvent = auditEvents1.find((e) => e.event?.event_type === "va.ingest_job_queued" && e.event?.resource_id === job1Created.job_id);
  const completedEvent = auditEvents1.find((e) => e.event?.event_type === "va.ingest_completed" && e.event?.resource_id === job1Created.job_id);
  check(
    "audit_queued_and_completed_metadata",
    audit1.status === 200 &&
      Boolean(queuedEvent) &&
      queuedEvent.event.metadata.files_total === 2 &&
      queuedEvent.event.metadata.bytes_total === 4195557 &&
      Array.isArray(queuedEvent.event.metadata.filenames) &&
      queuedEvent.event.metadata.filenames.includes("TEST_LOCAl_qkuxes.nessus") &&
      queuedEvent.event.metadata.filenames.includes("TEST_rqkwr5.nessus") &&
      Boolean(completedEvent) &&
      completedEvent.event.metadata.records_processed === 164 &&
      completedEvent.event.metadata.findings_created === 113 &&
      completedEvent.event.metadata.compliance_processed === 163 &&
      completedEvent.event.metadata.unmapped_groups === 0 &&
      Array.isArray(completedEvent.event.metadata.evidence_flags_updated) &&
      completedEvent.event.metadata.evidence_flags_updated.includes("host-ubuntu") &&
      completedEvent.event.metadata.evidence_flags_updated.includes("host-local"),
    { queued: queuedEvent?.event?.metadata, completed: completedEvent?.event?.metadata },
  );

  // Large background job #1: run on Findings, screenshot widget while running, verify auto-refresh on completion.
  const findingsReqBefore = report.apiRequests.filter((r) => r.method === "GET" && r.path === `/api/v1/projects/${pid}/findings`).length;
  const large1 = await startLargeJob(page, token, pid);
  check(
    "large_job_upload_202",
    large1.resp.status() === 202 && large1.job?.files_total === 1 && large1.job?.bytes_total === LARGE_SIZE,
    { status: large1.resp.status(), job: large1.job },
  );
  await page.goto(BASE + "/#/projects/" + pid + "/findings");
  await page.getByRole("heading", { name: "Findings" }).waitFor({ timeout: 60000 });
  await page.getByRole("tab", { name: /Compliance/ }).click();
  await page.waitForTimeout(300);
  const widgetRunning = await waitUntil(async () => {
    if ((await page.getByTestId("ingest-progress-widget").count()) === 0) return false;
    const cancelCount = await page.getByTestId("ingest-widget-cancel").count();
    if (cancelCount === 0) return false;
    const phase = await page.getByTestId("ingest-progress-phase").innerText();
    return phase.includes("Đang xử lý file") && !phase.includes("· 0 bản ghi");
  }, 30000, 150);
  const runningPhase = (await page.getByTestId("ingest-progress-phase").count()) > 0 ? await page.getByTestId("ingest-progress-phase").innerText() : "";
  const runningPercent = (await page.getByTestId("ingest-progress-percent").count()) > 0 ? await page.getByTestId("ingest-progress-percent").innerText() : "";
  const runningJobSnapshot = (await api(token, "GET", `/projects/${pid}/ingest/va/jobs/${large1.job.job_id}`)).data;
  await page.screenshot({ path: path.join(SHOTS, "01-findings-widget-running.png"), fullPage: false });
  check(
    "findings_widget_running_with_cancel_and_screenshot",
    widgetRunning &&
      (await page.getByTestId("ingest-widget-cancel").isVisible()) &&
      (await page.getByTestId("ingest-progress-widget").isVisible()) &&
      fs.existsSync(path.join(SHOTS, "01-findings-widget-running.png")) &&
      fs.statSync(path.join(SHOTS, "01-findings-widget-running.png")).size > 10000 &&
      runningJobSnapshot?.status === "RUNNING" &&
      runningJobSnapshot?.records_processed > 0,
    { phase: runningPhase, percent: runningPercent, jobStatus: runningJobSnapshot?.status, records: runningJobSnapshot?.records_processed },
  );

  const large1Wait = await waitJob(token, pid, large1.job.job_id, ["COMPLETED", "FAILED", "CANCELLED"], 240000);
  const large1Job = large1Wait.job;
  check(
    "large_job_completed_streaming_counts",
    large1Wait.ok &&
      large1Job?.status === "COMPLETED" &&
      large1Job?.records_processed === 120000 &&
      large1Job?.findings_created === 0 &&
      large1Job?.findings_updated === 0 &&
      large1Job?.compliance_processed === 120000 &&
      large1Job?.unmapped_groups === 0 &&
      large1Job?.files_done === 1 &&
      large1Job?.files_total === 1,
    large1Job,
  );
  const large1WidgetDone = await waitUntil(async () => {
    if ((await page.getByTestId("ingest-progress-widget").count()) === 0) return false;
    const text = await page.getByTestId("ingest-progress-widget").innerText();
    return text.includes("Đã nạp VA") && text.includes("120.000 bản ghi");
  }, 30000, 250);
  const findingsReqAfter = report.apiRequests.filter((r) => r.method === "GET" && r.path === `/api/v1/projects/${pid}/findings`).length;
  check(
    "findings_auto_refresh_on_large_job_completion",
    large1WidgetDone && findingsReqAfter > findingsReqBefore,
    { findingsReqBefore, findingsReqAfter, widget: (await page.getByTestId("ingest-progress-widget").innerText()).replace(/\n/g, " | ") },
  );
  await page.getByTestId("ingest-widget-dismiss").click();
  await waitUntil(async () => (await page.getByTestId("ingest-progress-widget").count()) === 0, 5000, 100);

  // Large background job #2: run on KPI, verify widget persists across navigation and auto-refresh on completion.
  const kpiReqBefore = report.apiRequests.filter((r) => r.method === "GET" && r.path === `/api/v1/projects/${pid}/kpi`).length;
  const large2 = await startLargeJob(page, token, pid);
  await page.goto(BASE + "/#/projects/" + pid + "/kpi");
  await page.getByTestId("kpi-page").waitFor({ timeout: 60000 });
  const kpiWidgetRunning = await waitUntil(async () => {
    if ((await page.getByTestId("ingest-progress-widget").count()) === 0) return false;
    return (await page.getByTestId("ingest-widget-cancel").count()) > 0;
  }, 30000, 150);
  const kpiRunningJob = (await api(token, "GET", `/projects/${pid}/ingest/va/jobs/${large2.job.job_id}`)).data;
  const large2Wait = await waitJob(token, pid, large2.job.job_id, ["COMPLETED", "FAILED", "CANCELLED"], 240000);
  const large2Job = large2Wait.job;
  const kpiWidgetDone = await waitUntil(async () => {
    if ((await page.getByTestId("ingest-progress-widget").count()) === 0) return false;
    const text = await page.getByTestId("ingest-progress-widget").innerText();
    return text.includes("Đã nạp VA") && text.includes("120.000 bản ghi");
  }, 30000, 250);
  const kpiReqAfter = report.apiRequests.filter((r) => r.method === "GET" && r.path === `/api/v1/projects/${pid}/kpi`).length;
  const kpiTotalText = await page.getByTestId("kpi-total-findings").innerText();
  const kpiComplianceText = await page.getByTestId("kpi-compliance").innerText();
  check(
    "kpi_widget_background_and_auto_refresh",
    kpiWidgetRunning &&
      ["QUEUED", "RUNNING"].includes(kpiRunningJob?.status) &&
      large2Wait.ok &&
      large2Job?.status === "COMPLETED" &&
      large2Job?.records_processed === 120000 &&
      kpiWidgetDone &&
      kpiReqAfter > kpiReqBefore &&
      kpiTotalText.trim() === "113" &&
      kpiComplianceText.trim() === "112",
    { kpiWidgetRunning, kpiRunningStatus: kpiRunningJob?.status, kpiReqBefore, kpiReqAfter, kpiTotalText, kpiComplianceText, job: large2Job },
  );
  await page.getByTestId("ingest-widget-dismiss").click();
  await waitUntil(async () => (await page.getByTestId("ingest-progress-widget").count()) === 0, 5000, 100);

  // Large background job #3: cancel while running, verify CANCELLED, audit, temp cleanup.
  const large3 = await startLargeJob(page, token, pid);
  await page.goto(BASE + "/#/projects/" + pid + "/findings");
  await page.getByRole("heading", { name: "Findings" }).waitFor({ timeout: 60000 });
  const cancelReady = await waitUntil(async () => {
    if ((await page.getByTestId("ingest-progress-widget").count()) === 0) return false;
    return (await page.getByTestId("ingest-widget-cancel").count()) > 0;
  }, 30000, 150);
  const beforeCancelJob = (await api(token, "GET", `/projects/${pid}/ingest/va/jobs/${large3.job.job_id}`)).data;
  await page.getByTestId("ingest-widget-cancel").click();
  const cancelWait = await waitJob(token, pid, large3.job.job_id, ["CANCELLED", "COMPLETED", "FAILED"], 60000);
  const cancelledJob = cancelWait.job;
  const cancelWidgetDone = await waitUntil(async () => {
    if ((await page.getByTestId("ingest-progress-widget").count()) === 0) return false;
    const text = await page.getByTestId("ingest-progress-widget").innerText();
    return text.includes("Đã hủy nạp VA") && text.includes("Đã hủy ·");
  }, 30000, 200);
  const cancelWidgetText = (await page.getByTestId("ingest-progress-widget").count()) > 0
    ? await page.getByTestId("ingest-progress-widget").innerText()
    : "";
  const cancelToast = await waitUntil(
    async () => (await page.locator(".toast-item").allInnerTexts()).some((t) => t.includes("Đã hủy nạp VA")),
    10000,
    150,
  );
  const tempAfterCancel = backendTempEntries();
  check(
    "cancel_running_job_cancelled_widget_toast_temp_clean",
    cancelReady &&
      beforeCancelJob?.status === "RUNNING" &&
      cancelWait.ok &&
      cancelledJob?.status === "CANCELLED" &&
      cancelledJob?.records_processed < 120000 &&
      cancelWidgetDone &&
      cancelToast &&
      tempAfterCancel === "",
    { beforeCancelStatus: beforeCancelJob?.status, beforeCancelRecords: beforeCancelJob?.records_processed, cancelledJob, widget: cancelWidgetText.replace(/\n/g, " | "), tempAfterCancel },
  );

  const audit2 = await api(token, "GET", `/audit/events?limit=1000&project_id=${pid}`);
  const auditEvents2 = audit2.status === 200 ? (audit2.data?.events || []) : [];
  const cancelRequestedEvent = auditEvents2.find((e) => e.event?.event_type === "va.ingest_cancel_requested" && e.event?.resource_id === large3.job.job_id);
  const cancelledEvent = auditEvents2.find((e) => e.event?.event_type === "va.ingest_cancelled" && e.event?.resource_id === large3.job.job_id);
  check(
    "audit_cancel_requested_and_cancelled",
    audit2.status === 200 &&
      Boolean(cancelRequestedEvent) &&
      Boolean(cancelledEvent) &&
      cancelledEvent.event.metadata.records_processed === cancelledJob?.records_processed &&
      cancelledEvent.event.metadata.records_processed < 120000,
    { requested: cancelRequestedEvent?.event?.metadata, cancelled: cancelledEvent?.event?.metadata },
  );

  await page.getByTestId("ingest-widget-dismiss").click();
  await waitUntil(async () => (await page.getByTestId("ingest-progress-widget").count()) === 0, 5000, 100);
  await waitToastsGone(page);

  const csp = await page.evaluate(() => window.__csp || []);
  report.csp = csp;
  check(
    "no_console_page_csp_external_failed_http_errors",
    report.consoleErrors.length === 0 &&
      report.pageErrors.length === 0 &&
      report.csp.length === 0 &&
      report.external.length === 0 &&
      report.failed.length === 0 &&
      report.bad.length === 0,
    { consoleErrors: report.consoleErrors, pageErrors: report.pageErrors, csp: report.csp, external: report.external, failed: report.failed, bad: report.bad },
  );

  const uiJobPosts = report.ingestRequests.filter((r) => r.method === "POST" && /\/ingest\/va\/jobs$/.test(new URL(r.url).pathname));
  check(
    "ui_job_uploads_use_multipart_jobs_endpoint",
    uiJobPosts.length >= 4 && uiJobPosts.every((r) => r.contentType.includes("multipart/form-data")),
    uiJobPosts,
  );

  fs.writeFileSync(path.join(SHOTS, "report.json"), JSON.stringify(report, null, 2));
  const failed = Object.entries(report.checks).filter(([, v]) => !v.ok);
  console.log(`SUMMARY ${Object.keys(report.checks).length - failed.length}/${Object.keys(report.checks).length} checks passed`);
  if (failed.length) {
    console.log("FAILED", failed.map(([k]) => k).join(", "));
    process.exitCode = 1;
  }
  await context.close();
} finally {
  await browser.close();
}
