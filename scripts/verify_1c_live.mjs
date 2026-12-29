import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";

const require = createRequire("/home/ubuntu/AutoRewardPlus-v7.2.1/node_modules/");
const { chromium } = require("playwright");

const BASE = "http://localhost:18080";
const PASSWORD = "Demo@12345";
const FIX = path.resolve("backend/tests/fixtures/sample_data");
const SHOTS = "/tmp/verify_1c";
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
    if (msg.type() === "error") {
      report.consoleErrors.push({ role, text: msg.text(), location: msg.location() });
    }
  });
  page.on("pageerror", (err) => {
    report.pageErrors.push({ role, text: err.message });
  });
  page.on("request", (req) => {
    try {
      const u = new URL(req.url());
      if (!["localhost", "127.0.0.1"].includes(u.hostname)) {
        report.externalRequests.push({ role, url: req.url() });
      }
    } catch {
      // ignore
    }
  });
  page.on("requestfailed", (req) => {
    report.failedRequests.push({ role, url: req.url(), failure: req.failure()?.errorText });
  });
  page.on("response", (res) => {
    if (res.status() >= 400) {
      report.badResponses.push({ role, url: res.url(), status: res.status() });
    }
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

async function waitForDataRows(page, timeout = 20000) {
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

async function openProjectFromList(page, projectName) {
  await page.goto(BASE + "/#/projects");
  await waitForDataRows(page);
  await page.locator("table tbody tr", { hasText: projectName }).first().click();
  await page.waitForURL(/#\/projects\/[0-9a-f-]+\/diagram/, { timeout: 90000 });
  return new URL(page.url()).hash.split("/")[2];
}

const INVALID_XML =
  '<mxfile host="app.diagrams.net"><diagram id="bad-1" name="Bad"><mxGraphModel><root><mxCell id="0"/><mxCell id="1" parent="0"/><object label="Bad" asset_key="BAD KEY" id="c-bad"><mxCell vertex="1" parent="1"/></object></root></mxGraphModel></diagram></mxfile>';

const CHROME_PATH = process.env.CHROME_PATH || "/home/ubuntu/.cache/ms-playwright/chromium-1260/chrome-linux-arm64/chrome";
const browser = await chromium.launch({ headless: true, executablePath: CHROME_PATH, args: ["--no-sandbox"] });
const projectName = "Payments Pilot 1C " + Date.now();

try {
  // ---------- Pre-login DEV_INFRA and RISK_OWNER to capture their Keycloak subject UUIDs ----------
  const devPre = await loginAs(browser, "dev-infra");
  const devInfraSub = devPre.me.subject;
  check("dev_infra_login", devPre.me.role === "DEV_INFRA", { role: devPre.me.role, subject: devInfraSub });
  await closeSession(devPre, "dev-infra-pre");

  const riskPre = await loginAs(browser, "sac-riskowner");
  const riskOwnerSub = riskPre.me.subject;
  check("risk_owner_login", riskPre.me.role === "RISK_OWNER", { role: riskPre.me.role, subject: riskOwnerSub });
  await closeSession(riskPre, "sac-riskowner-pre");

  // ---------- SAC flow ----------
  const sac = await loginAs(browser, "sac-lead");
  const sacPage = sac.page;
  check("sac_login", sac.me.role === "SAC_LEAD", { role: sac.me.role, subject: sac.me.subject });
  check("sac_lands_on_projects", sacPage.url().includes("#/projects"), sacPage.url());

  await sacPage.getByRole("button", { name: "Tạo dự án" }).first().click();
  let dialog = sacPage.getByRole("dialog");
  await dialog.locator('input[placeholder="VD: Payments Pilot"]').fill(projectName);
  await dialog.getByRole("button", { name: "Tạo dự án" }).click();
  await sacPage.waitForURL(/#\/projects\/[0-9a-f-]+\/diagram/, { timeout: 90000 });
  const pid = new URL(sacPage.url()).hash.split("/")[2];
  step("project_created", { pid, projectName });

  await sacPage.waitForSelector('[data-testid="drawio-frame"][data-ready="true"]', { timeout: 150000 });
  const iframeSrc = await sacPage.locator('[data-testid="drawio-frame"] iframe').getAttribute("src");
  check(
    "drawio_embed_params",
    Boolean(iframeSrc) && ["embed=1", "proto=json", "spin=1", "noSaveBtn=1", "libraries=1", "offline=1"].every((p) => iframeSrc.includes(p)),
    iframeSrc,
  );
  const drawioStatus = await sacPage.locator('[data-testid="drawio-status"]').innerText();
  check("drawio_ready", drawioStatus.includes("sẵn sàng"), drawioStatus);

  // Theme toggle checks on DiagramStudio (drawio-frame present)
  await sacPage.click('[data-testid="theme-dark"]');
  const darkState = await sacPage.evaluate(() => {
    const logo = document.querySelector(".sidebar-logo");
    const frame = document.querySelector(".drawio-frame");
    return {
      dark: document.documentElement.classList.contains("dark"),
      stored: localStorage.getItem("vaa.theme"),
      logoFilter: logo ? getComputedStyle(logo).filter : null,
      frameBg: frame ? getComputedStyle(frame).backgroundColor : null,
    };
  });
  check("theme_dark_applies", darkState.dark && darkState.stored === "dark", darkState);
  check("sidebar_logo_inverted_dark", Boolean(darkState.logoFilter) && darkState.logoFilter !== "none", darkState.logoFilter);
  check("drawio_frame_light_canvas_dark", darkState.frameBg === "rgb(255, 255, 255)", darkState.frameBg);
  await sacPage.screenshot({ path: path.join(SHOTS, "01-diagram-dark.png") });

  await sacPage.click('[data-testid="theme-light"]');
  const lightState = await sacPage.evaluate(() => ({
    dark: document.documentElement.classList.contains("dark"),
    stored: localStorage.getItem("vaa.theme"),
  }));
  check("theme_light_applies", !lightState.dark && lightState.stored === "light", lightState);
  await sacPage.click('[data-testid="theme-system"]');
  const systemState = await sacPage.evaluate(() => ({
    stored: localStorage.getItem("vaa.theme"),
    dark: document.documentElement.classList.contains("dark"),
  }));
  check("theme_system_applies", systemState.stored === "system", systemState);
  await sacPage.click('[data-testid="theme-light"]');

  // Ingest K8s
  await sacPage.getByRole("tab", { name: /Ingest K8s \/ VA/ }).click();
  await sacPage.setInputFiles('[data-testid="k8s-sanitized-input"]', path.join(FIX, "k8s_pay-prod_sanitized.json"));
  await sacPage.setInputFiles('[data-testid="k8s-crb-input"]', path.join(FIX, "k8s_pay-prod_clusterrolebindings.json"));
  await sacPage.setInputFiles('[data-testid="k8s-roles-input"]', path.join(FIX, "k8s_pay-prod_rbac_roles.json"));
  await sacPage.getByRole("button", { name: "Chạy Ingest K8s" }).click();
  await sacPage.waitForSelector('[data-testid="ingest-k8s-summary"]', { timeout: 150000 });
  const k8sSummary = await sacPage.locator('[data-testid="ingest-k8s-summary"]').innerText();
  check("ingest_k8s", k8sSummary.includes("workload"), k8sSummary.replace(/\n/g, " | "));

  // Ingest VA
  await sacPage.setInputFiles('[data-testid="va-csv-input"]', path.join(FIX, "sample_va_findings.csv"));
  await sacPage.getByRole("button", { name: "Chạy Ingest VA" }).click();
  await sacPage.waitForSelector('[data-testid="ingest-va-summary"]', { timeout: 150000 });
  const vaSummary = await sacPage.locator('[data-testid="ingest-va-summary"]').innerText();
  check("ingest_va", vaSummary.includes("bản ghi"), vaSummary.replace(/\n/g, " | "));

  // Add assets referenced by the sample DFD
  await sacPage.getByRole("tab", { name: /^Assets/ }).click();
  const assetsToAdd = [
    ["ext-user", "Team-Payment", "EXTERNAL"],
    ["ing-public", "Platform-Infra", "EDGE"],
    ["svc-auth", "Team-Identity", "APP"],
    ["svc-payment-gw", "Team-Payment", "APP"],
    ["svc-worker-recon", "Team-Payment", "APP"],
    ["svc-worker-notify", "Team-Payment", "APP"],
    ["db-core", "Team-Data", "DATA"],
  ];
  for (const [key, team, zone] of assetsToAdd) {
    await sacPage.getByRole("button", { name: "Thêm asset" }).click();
    dialog = sacPage.getByRole("dialog");
    await dialog.locator('input[placeholder="svc-payment-gw"]').fill(key);
    await dialog.locator('input[placeholder="Team-Payment"]').fill(team);
    await dialog.locator('input[placeholder="APP"]').fill(zone);
    await dialog.locator("textarea").fill(JSON.stringify({ k8s_workload: key }));
    await dialog.getByRole("button", { name: "Lưu asset" }).click();
    await dialog.waitFor({ state: "detached", timeout: 90000 });
    await sacPage.getByRole("cell", { name: key, exact: true }).first().waitFor({ timeout: 90000 });
  }
  step("assets_added", { count: assetsToAdd.length });

  // Add flows referenced by the sample DFD
  await sacPage.getByRole("tab", { name: /^Flows/ }).click();
  const flowsToAdd = [
    "ext-user->svc-auth:https-login",
    "ext-user->svc-payment-gw:https-webhook",
    "svc-payment-gw->db-core:postgres-tls",
  ];
  for (const flowKey of flowsToAdd) {
    await sacPage.getByRole("button", { name: "Thêm flow" }).click();
    dialog = sacPage.getByRole("dialog");
    await dialog.locator('input[placeholder="ext-user->svc-auth:https-login"]').fill(flowKey);
    await dialog.getByRole("button", { name: "Lưu flow" }).click();
    await dialog.waitFor({ state: "detached", timeout: 90000 });
    await sacPage.getByRole("cell", { name: flowKey, exact: true }).first().waitFor({ timeout: 90000 });
  }
  step("flows_added", { count: flowsToAdd.length });

  // Draw.io: load invalid XML -> lint shows error code
  await sacPage.getByRole("button", { name: "Nạp XML" }).click();
  dialog = sacPage.getByRole("dialog");
  await dialog.locator('[data-testid="xml-input"]').fill(INVALID_XML);
  await dialog.getByRole("button", { name: "Nạp vào Draw.io" }).click();
  await dialog.waitFor({ state: "detached", timeout: 90000 });
  await sacPage.getByRole("button", { name: "Lint XML" }).click();
  await sacPage.waitForSelector('[data-testid="lint-result"]', { timeout: 90000 });
  const lintErrorCodes = await sacPage.locator('[data-testid="lint-error-code"]').allInnerTexts();
  check("lint_error_code_shown", lintErrorCodes.includes("BAD_ASSET_KEY"), lintErrorCodes);

  // Draw.io: load valid sample XML -> export from Draw.io -> lint OK -> save version
  const sampleXml = fs.readFileSync(path.join(FIX, "sample_system_dfd_v0.drawio"), "utf8");
  await sacPage.getByRole("button", { name: "Nạp XML" }).click();
  dialog = sacPage.getByRole("dialog");
  await dialog.locator('[data-testid="xml-input"]').fill(sampleXml);
  await dialog.getByRole("button", { name: "Nạp vào Draw.io" }).click();
  await dialog.waitFor({ state: "detached", timeout: 90000 });
  await sacPage.getByRole("button", { name: "Lấy XML từ Draw.io" }).click();
  await sacPage.getByText("Đã lấy XML từ Draw.io").waitFor({ timeout: 150000 });
  const exportToast = await sacPage.getByText("Đã lấy XML từ Draw.io").innerText();
  check("drawio_export_xml", exportToast.includes("Đã lấy XML từ Draw.io"), exportToast);
  await sacPage.getByRole("button", { name: "Lint XML" }).click();
  await sacPage.waitForFunction(
    () => document.querySelector('[data-testid="lint-result"]')?.textContent?.includes("Lint OK"),
    null,
    { timeout: 90000 },
  );
  const lintOkText = await sacPage.locator('[data-testid="lint-result"]').innerText();
  check("lint_ok", lintOkText.includes("Lint OK"), lintOkText.split("\n")[0]);
  await sacPage.getByRole("button", { name: "Lưu phiên bản" }).click();
  await sacPage.getByText("Đã lưu phiên bản").waitFor({ timeout: 90000 });
  await sacPage.getByText("Phiên bản sơ đồ đã lưu").waitFor({ timeout: 90000 });
  const versionText = await sacPage.locator("table").last().innerText();
  check("diagram_version_saved", versionText.includes("v1"), versionText.replace(/\s+/g, " ").slice(0, 160));
  await sacPage.screenshot({ path: path.join(SHOTS, "02-diagram-saved.png") });

  // Co-modeling questions exist
  await sacPage.goto(BASE + "/#/projects/" + pid + "/comodeling");
  await sacPage.waitForSelector('[data-testid="question-card"]', { timeout: 90000 });
  const questionCount = await sacPage.locator('[data-testid="question-card"]').count();
  check("comodeling_questions_present", questionCount > 0, { questionCount });

  // Findings: SAC notes + VA evidence + close finding + export excel
  await sacPage.goto(BASE + "/#/projects/" + pid + "/findings");
  await waitForDataRows(sacPage);
  await sacPage.locator("table tbody tr").first().click();
  await sacPage.getByRole("dialog").waitFor({ timeout: 90000 });
  await sacPage.getByRole("tab", { name: "SAC Exploit Notes" }).click();
  await sacPage.locator('[data-testid="sac-notes-textarea"]').fill("SAC-only exploit notes: internal chain, never expose to DEV_INFRA.");
  await sacPage.getByRole("button", { name: "Lưu SAC Exploit Notes" }).click();
  await sacPage.getByText("SAC Exploit Notes (mã hóa AES-256-GCM, nonce mới)").waitFor({ timeout: 90000 });
  await sacPage.getByRole("tab", { name: "VA Raw Evidence" }).click();
  await sacPage.locator('[data-testid="va-evidence-textarea"]').fill("Raw VA evidence: scanner output, encrypted at rest.");
  await sacPage.getByRole("button", { name: "Lưu VA Raw Evidence" }).click();
  await sacPage.getByText("VA Raw Evidence (mã hóa AES-256-GCM, nonce mới)").waitFor({ timeout: 90000 });
  check("sac_notes_saved", true);
  await sacPage.keyboard.press("Escape");
  await sacPage.getByRole("dialog").waitFor({ state: "detached", timeout: 90000 });

  // Close a VA-CVE finding as CLOSED
  await sacPage.getByRole("tab", { name: /VA-CVE/ }).click();
  await waitForDataRows(sacPage);
  await sacPage.locator("table tbody tr").first().click();
  const vaDrawer = sacPage.getByRole("dialog");
  await vaDrawer.waitFor({ timeout: 90000 });
  const vaTitle = await vaDrawer.locator("h2").innerText();
  await vaDrawer.getByRole("button", { name: "Đóng finding (CLOSED)" }).click();
  await sacPage.getByText("Đã cập nhật trạng thái").waitFor({ timeout: 90000 });
  await vaDrawer.getByText("CLOSED", { exact: true }).first().waitFor({ timeout: 90000 });
  check("sac_closes_finding_closed", true, { vaTitle });
  await sacPage.keyboard.press("Escape");
  await sacPage.getByRole("dialog").waitFor({ state: "detached", timeout: 90000 });

  // Export Excel
  const [download] = await Promise.all([
    sacPage.waitForEvent("download", { timeout: 150000 }),
    sacPage.getByRole("button", { name: "Export Excel" }).click(),
  ]);
  const dlPath = await download.path();
  const dlSize = dlPath ? fs.statSync(dlPath).size : 0;
  check("export_excel_download", dlSize > 1000 && download.suggestedFilename().endsWith(".xlsx"), {
    filename: download.suggestedFilename(),
    size: dlSize,
  });
  check("sync_jira_button_present", (await sacPage.getByRole("button", { name: "Sync Jira" }).count()) === 1);

  // Members: add DEV_INFRA + RISK_OWNER subjects
  await sacPage.goto(BASE + "/#/projects/" + pid + "/members");
  await sacPage.waitForSelector('[data-testid="member-subject-input"]', { timeout: 90000 });
  for (const [subject, role] of [
    [devInfraSub, "DEV_INFRA"],
    [riskOwnerSub, "RISK_OWNER"],
  ]) {
    await sacPage.fill('[data-testid="member-subject-input"]', subject);
    await sacPage.getByLabel("Vai trò membership").selectOption(role);
    await sacPage.getByRole("button", { name: "Thêm thành viên" }).click();
    await sacPage.getByText("Đã thêm thành viên").last().waitFor({ timeout: 90000 });
    await sacPage.getByRole("cell", { name: subject, exact: true }).waitFor({ timeout: 90000 });
  }
  check("members_added", true, { devInfraSub, riskOwnerSub });
  await sacPage.screenshot({ path: path.join(SHOTS, "03-members.png") });
  await closeSession(sac, "sac-lead");

  // ---------- DEV_INFRA flow ----------
  const dev = await loginAs(browser, "dev-infra");
  const devPage = dev.page;
  const devPid = await openProjectFromList(devPage, projectName);
  check("dev_infra_sees_project", devPid === pid, { devPid });
  await devPage.waitForSelector('[data-testid="drawio-frame"][data-ready="true"]', { timeout: 150000 });
  check("dev_infra_diagram_readonly", (await devPage.getByRole("button", { name: "Nạp XML" }).count()) === 0);

  await devPage.goto(BASE + "/#/projects/" + pid + "/comodeling");
  await devPage.waitForSelector('[data-testid="question-card"]', { timeout: 90000 });
  const firstCard = devPage.locator('[data-testid="question-card"]').first();
  const answeredQuestion = await firstCard.innerText();
  await firstCard.getByRole("button", { name: "VERIFIED_FALSE" }).click();
  await devPage.getByText("Đã cập nhật câu trả lời").waitFor({ timeout: 90000 });
  check("dev_infra_answers_comodeling", true, answeredQuestion.split("\n").slice(0, 2).join(" | "));

  await devPage.goto(BASE + "/#/projects/" + pid + "/findings");
  await waitForDataRows(devPage);
  await devPage.locator("table tbody tr").first().click();
  const devDrawer = devPage.getByRole("dialog");
  await devDrawer.waitFor({ timeout: 90000 });
  const devFindingTitle = await devDrawer.locator("h2").innerText();
  const devTabs = await devDrawer.getByRole("tab").allInnerTexts();
  check("dev_infra_masked_tabs_hidden", !devTabs.some((t) => t.includes("SAC Exploit Notes") || t.includes("VA Raw Evidence")), devTabs);
  check("dev_infra_hidden_notice", (await devDrawer.getByText(/bị ẩn với vai trò DEV_INFRA/).count()) === 1);
  const devStatusSelect = devDrawer.getByLabel(/Cập nhật trạng thái/);
  const devOptions = await devStatusSelect.locator("option").allInnerTexts();
  check("dev_infra_status_cap", JSON.stringify(devOptions) === JSON.stringify(["OPEN", "IN_PROGRESS", "READY_FOR_RETEST"]), devOptions);
  await devStatusSelect.selectOption("READY_FOR_RETEST");
  await devPage.getByText("Đã cập nhật trạng thái").waitFor({ timeout: 90000 });
  await devDrawer.getByText("READY_FOR_RETEST", { exact: true }).first().waitFor({ timeout: 90000 });
  check("dev_infra_moves_to_ready_for_retest", true, { devFindingTitle });
  await devPage.screenshot({ path: path.join(SHOTS, "04-dev-infra-finding.png") });
  await devPage.keyboard.press("Escape");
  await closeSession(dev, "dev-infra");

  // ---------- SAC runs Rule Engine after DEV_INFRA answers ----------
  const sac2 = await loginAs(browser, "sac-lead");
  await sac2.page.goto(BASE + "/#/projects/" + pid + "/comodeling");
  await sac2.page.waitForSelector('[data-testid="question-card"]', { timeout: 90000 });
  await sac2.page.getByRole("button", { name: "Chạy lại Rule Engine" }).click();
  await sac2.page.getByText("Đã chạy lại Rule Engine").waitFor({ timeout: 90000 });
  check("sac_reruns_rule_engine", true);
  await closeSession(sac2, "sac-lead-2");

  // ---------- RISK_OWNER flow ----------
  const risk = await loginAs(browser, "sac-riskowner");
  const riskPage = risk.page;
  const riskPid = await openProjectFromList(riskPage, projectName);
  check("risk_owner_sees_project", riskPid === pid, { riskPid });
  await riskPage.waitForSelector('[data-testid="drawio-frame"][data-ready="true"]', { timeout: 150000 });
  await riskPage.goto(BASE + "/#/projects/" + pid + "/signoff");
  await riskPage.waitForSelector('[data-testid="review-date-input"]', { timeout: 90000 });
  await riskPage.waitForFunction(
    () => {
      const sel = document.querySelector("#select-finding");
      return Boolean(sel) && sel.options.length > 0 && !sel.options[0].textContent.includes("Chưa có finding");
    },
    null,
    { timeout: 90000 },
  );
  const findingSelect = riskPage.getByLabel("Finding");
  const findingOptions = await findingSelect.locator("option").allInnerTexts();
  const targetOption = findingOptions.find((o) => o.includes(devFindingTitle)) || findingOptions[0];
  const targetValue = await findingSelect.locator("option", { hasText: targetOption }).first().getAttribute("value");
  await findingSelect.selectOption(targetValue);
  await riskPage.fill('[data-testid="review-date-input"]', "2027-06-30");
  await riskPage.fill('[data-testid="justification-input"]', "Accepted risk with compensating controls; review in 6 months.");
  await riskPage.getByRole("button", { name: "Phê duyệt & Sinh Snapshot" }).click();
  await riskPage.getByText("Đã phê duyệt Risk Acceptance").waitFor({ timeout: 90000 });
  await riskPage.getByRole("button", { name: "Xem chi tiết" }).first().waitFor({ timeout: 90000 });
  const snapshotRowText = await riskPage.locator("table tbody tr").first().innerText();
  check("risk_owner_snapshot_created", snapshotRowText.includes("2027-06-30"), snapshotRowText.replace(/\s+/g, " ").slice(0, 200));

  // Dark mode + word-page white check
  await riskPage.click('[data-testid="theme-dark"]');
  await riskPage.getByRole("button", { name: "Xem chi tiết" }).first().click();
  await riskPage.waitForSelector('[data-testid="word-page"]', { timeout: 90000 });
  const wordPageStyle = await riskPage.evaluate(() => {
    const el = document.querySelector('[data-testid="word-page"]');
    const cs = getComputedStyle(el);
    return { bg: cs.backgroundColor, color: cs.color, dark: document.documentElement.classList.contains("dark") };
  });
  check("word_page_white_in_dark_mode", wordPageStyle.dark && wordPageStyle.bg === "rgb(255, 255, 255)" && wordPageStyle.color === "rgb(17, 24, 39)", wordPageStyle);
  await riskPage.screenshot({ path: path.join(SHOTS, "05-snapshot-wordpage-dark.png") });
  await riskPage.keyboard.press("Escape");
  await riskPage.getByRole("dialog").waitFor({ state: "detached", timeout: 90000 });
  await riskPage.click('[data-testid="theme-light"]');

  // RISK_OWNER can read Audit Log
  await riskPage.goto(BASE + "/#/audit");
  await riskPage.getByRole("heading", { name: "Audit Log" }).waitFor({ timeout: 90000 });
  await riskPage.waitForFunction(
    () => {
      const t = document.querySelector("table");
      return Boolean(t) && !t.innerText.includes("Đang tải");
    },
    null,
    { timeout: 90000 },
  );
  const riskAuditText = await riskPage.locator("table").innerText();
  const riskAuditForbidden = await riskPage.locator('[data-testid="forbidden-card"]').count();
  check("risk_owner_reads_audit", riskAuditForbidden === 0 && riskAuditText.includes("EVENT"), riskAuditText.slice(0, 120).replace(/\s+/g, " "));
  await closeSession(risk, "sac-riskowner");

  // ---------- SECURITY_AUDITOR flow ----------
  const auditor = await loginAs(browser, "sac-auditor");
  const auditorPage = auditor.page;
  const auditorPid = await openProjectFromList(auditorPage, projectName);
  check("auditor_sees_project", auditorPid === pid, { auditorPid });
  await auditorPage.waitForSelector('[data-testid="drawio-frame"][data-ready="true"]', { timeout: 150000 });
  check("auditor_diagram_readonly", (await auditorPage.getByRole("button", { name: "Nạp XML" }).count()) === 0);

  await auditorPage.goto(BASE + "/#/projects/" + pid + "/signoff");
  await auditorPage.getByRole("button", { name: "Xem chi tiết" }).first().waitFor({ timeout: 90000 });
  check("auditor_signoff_readonly", (await auditorPage.locator('[data-testid="review-date-input"]').count()) === 0);
  await auditorPage.getByRole("button", { name: "Xem chi tiết" }).first().click();
  await auditorPage.waitForSelector('[data-testid="word-page"]', { timeout: 90000 });
  check("auditor_views_snapshot", true);
  await auditorPage.keyboard.press("Escape");
  await auditorPage.getByRole("dialog").waitFor({ state: "detached", timeout: 90000 });

  await auditorPage.goto(BASE + "/#/projects/" + pid + "/findings");
  await waitForDataRows(auditorPage);
  await auditorPage.locator("table tbody tr").first().click();
  const auditorDrawer = auditorPage.getByRole("dialog");
  await auditorDrawer.waitFor({ timeout: 90000 });
  await auditorDrawer.getByRole("tab", { name: "SAC Exploit Notes" }).click();
  const auditorNotesDisabled = await auditorDrawer.locator('[data-testid="sac-notes-textarea"]').isDisabled();
  const auditorSaveCount = await auditorDrawer.getByRole("button", { name: "Lưu SAC Exploit Notes" }).count();
  check("auditor_notes_readonly", auditorNotesDisabled && auditorSaveCount === 0, { auditorNotesDisabled, auditorSaveCount });
  await auditorPage.keyboard.press("Escape");
  await auditorPage.getByRole("dialog").waitFor({ state: "detached", timeout: 90000 });

  await auditorPage.goto(BASE + "/#/audit");
  await auditorPage.waitForFunction(() => document.querySelector("table")?.innerText.includes("snapshot.created"), null, { timeout: 90000 });
  const auditText = await auditorPage.locator("table").innerText();
  const requiredEvents = ["project.created", "project.member_added", "diagram.uploaded", "finding.sac_notes_updated", "finding.status_changed", "flow.verification_answered", "rules.evaluated", "snapshot.created", "auth.login"];
  const missingEvents = requiredEvents.filter((ev) => !auditText.includes(ev));
  check("audit_log_events_present", missingEvents.length === 0, { missingEvents });
  await auditorPage.screenshot({ path: path.join(SHOTS, "06-audit-log.png") });
  await closeSession(auditor, "sac-auditor");

  // ---------- PLATFORM_ADMIN flow ----------
  const admin = await loginAs(browser, "sac-admin");
  const adminPage = admin.page;
  await adminPage.waitForSelector("text=Sức khỏe hệ thống", { timeout: 90000 });
  check("admin_lands_on_health", adminPage.url().includes("#/admin/health"), adminPage.url());
  const adminNav = await adminPage.locator("nav").innerText();
  check("admin_nav_no_project_items", !adminNav.includes("Diagram Studio") && !adminNav.includes("Findings"), adminNav.replace(/\n/g, " | "));
  const healthText = await adminPage.locator("main").innerText();
  check("admin_health_components", healthText.includes("database") && healthText.includes("kms") && healthText.includes("audit"), healthText.slice(0, 160).replace(/\n/g, " | "));
  await adminPage.screenshot({ path: path.join(SHOTS, "07-admin-health.png") });

  await adminPage.goto(BASE + "/#/projects/" + pid + "/findings");
  await adminPage.waitForSelector('[data-testid="forbidden-card"]', { timeout: 90000 });
  const forbiddenText = await adminPage.locator('[data-testid="forbidden-card"]').innerText();
  check("admin_blocked_on_project_findings", forbiddenText.includes("403"), forbiddenText.replace(/\n/g, " | ").slice(0, 160));
  await adminPage.screenshot({ path: path.join(SHOTS, "08-admin-forbidden.png") });
  await adminPage.goto(BASE + "/#/projects");
  await adminPage.waitForSelector('[data-testid="forbidden-card"]', { timeout: 90000 });
  check("admin_blocked_on_projects", true);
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
  fs.writeFileSync("/tmp/verify_1c_report.json", JSON.stringify(report, null, 2));
  console.log("REPORT /tmp/verify_1c_report.json");
  const failed = Object.entries(report.checks).filter(([, v]) => !v.ok).map(([k]) => k);
  console.log("SUMMARY", JSON.stringify({ total: Object.keys(report.checks).length, failed, consoleErrors: report.consoleErrors.length, csp: report.cspViolations.length, external: report.externalRequests.length, badResponses: report.badResponses.length }));
}
