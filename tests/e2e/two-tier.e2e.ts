/*
 * Phase 6.3 browser test: the real pages, served by the production build,
 * with a local fake Gmail API and a disposable database. No Google, AI, or
 * threat-intelligence service is contacted.
 *
 *   npm run build
 *   TEST_DATABASE_URL=postgresql://... npm run test:e2e
 *
 * It seeds data through the same library code the app uses (metadata-only
 * sync, Basic Analysis, labels, one Deep Check), signs in with a database
 * session, drives Chromium, checks the privacy boundaries, and saves
 * screenshots to docs/screenshots/phase6.3.
 */
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { spawn, type ChildProcess } from "node:child_process";
import { appendFileSync, mkdirSync, writeFileSync } from "node:fs";
import AxeBuilder from "@axe-core/playwright";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chromium, devices, firefox, webkit, type Page } from "playwright";
import { fakeGmail, PHISHING_HEADERS } from "../db/fake-gmail";

const DB = process.env.TEST_DATABASE_URL;
if (!DB) {
  console.log("TEST_DATABASE_URL is not set; skipping the browser test.");
  process.exit(0);
}
const PORT = 3217;
const ORIGIN = `http://127.0.0.1:${PORT}`;
/*
 * Browser engine: --browser=chromium (default), firefox, or webkit (Phase 7b).
 * Only the Chromium run writes the documented screenshots and the
 * accessibility record; other engines write their screenshots to a temporary
 * folder and their own result file, so recorded artifacts are not replaced.
 */
const BROWSER = (process.argv
  .find((arg) => arg.startsWith("--browser="))
  ?.split("=")[1] ?? "chromium") as "chromium" | "firefox" | "webkit";
const ENGINE = { chromium, firefox, webkit }[BROWSER];
if (!ENGINE) throw new Error("--browser=chromium|firefox|webkit");
const PRIMARY = BROWSER === "chromium";
const OUT = PRIMARY
  ? "docs/screenshots/phase6.3"
  : join(tmpdir(), `mailshield-e2e-${BROWSER}`);
const CANARY = `CANARY-E2E-${randomBytes(4).toString("hex")}`;

const CLEAN_HEADERS = [
  { name: "From", value: "Example Billing <billing@example.com>" },
  { name: "Return-Path", value: "<bounce@example.com>" },
  { name: "To", value: "student@example.test" },
  { name: "Subject", value: "Your monthly statement is available" },
  { name: "Date", value: new Date().toUTCString() },
  {
    name: "Authentication-Results",
    value:
      "mx.google.com; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com; dmarc=pass",
  },
  {
    name: "Received",
    value:
      "from mail.example.com (mail.example.com [8.8.4.4]) by mx.google.com; Mon, 30 Nov 2026 09:00:00 +0000",
  },
];

async function main() {
  mkdirSync(OUT, { recursive: true });
  const env: Record<string, string> = {
    DATABASE_URL: DB!,
    TOKEN_ENCRYPTION_KEY: randomBytes(32).toString("base64"),
    AUTH_SECRET: randomBytes(32).toString("hex"),
    APP_URL: ORIGIN,
    GOOGLE_CLIENT_ID: "e2e-client",
    GOOGLE_CLIENT_SECRET: "e2e-secret",
    PLAYBOOK_ENABLED: "true",
    PLAYBOOK_TOOL_MODE: "mock",
    // Phase 6.5: this flow exercises the dormant website Gmail integration
    // (fake Gmail) in its explicitly re-activated mode; the dormant default
    // is covered by tests/phase65-least-privilege.test.ts and the DB test.
    GMAIL_MONITORING_ENABLED: "true",
    GMAIL_RESTRICTED_SCOPES_VERIFIED: "true",
  };
  const fake = await fakeGmail({
    canary: CANARY,
    headers: PHISHING_HEADERS,
    headersById: { "msg-clean": CLEAN_HEADERS },
    messageIds: ["msg-phish", "msg-clean", "msg-deep"],
    labels: [{ id: "Label_user_work", name: "Work", type: "user" }],
  });
  Object.assign(process.env, env, { GMAIL_API_TEST_ROOT_URL: fake.root });

  // ---- Seed through the application's own code ----
  const root = new URL("../../", import.meta.url);
  const load = (path: string) => import(new URL(path, root).href);
  const { prisma } = await load("lib/db.ts");
  const { encryptSecret } = await load("lib/token-crypto.ts");
  const monitor = await load("lib/gmail/monitor.ts");
  const deepCheck = await load("lib/deep-check/service.ts");
  const orchestrator = await load("lib/playbook/orchestrator.ts");
  const labels = await load("lib/gmail/labels.ts");
  const { storeEmlUpload } = await load("lib/eml.ts");
  const tier = await load("lib/tier-context.ts");
  const basic = await load("lib/basic/service.ts");

  const userId = `e2e-${randomBytes(4).toString("hex")}`;
  const sessionToken = randomBytes(24).toString("hex");
  let server: ChildProcess | null = null;
  try {
    await prisma.user.create({
      data: {
        id: userId,
        name: "Test Student",
        email: `${userId}@example.test`,
        threatIntelLookupsEnabled: false,
      },
    });
    await prisma.session.create({
      data: { userId, sessionToken, expires: new Date(Date.now() + 3_600_000) },
    });
    await prisma.gmailConnection.create({
      data: {
        userId,
        mailboxEmail: `${userId}@example.test`,
        accessTokenEncrypted: encryptSecret("fake-access-token"),
        tokenExpiresAt: new Date(Date.now() + 3_600_000),
        status: "CONNECTED",
        historyId: "100",
        monitoringEnabled: true,
        watchExpiresAt: new Date(Date.now() + 6 * 24 * 3_600_000),
        watchRenewedAt: new Date(),
        lastNotificationAt: new Date(),
        grantedScopes:
          "https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/gmail.modify",
        labelsEnabled: true,
      },
    });
    // Automatic path: metadata sync, Basic Analysis, labels.
    await monitor.processMailbox(userId, "PUSH");
    const fullBeforeDeepCheck = fake.seen.filter(
      (item) => item.query.format?.[0] === "full",
    ).length;
    assert.equal(fullBeforeDeepCheck, 0, "automatic path read no content");
    const deepEmail = await prisma.storedEmail.findFirst({
      where: { userId, gmailMessageId: "msg-deep" },
    });
    // A user-started Deep Check of one Gmail message (no AI configured).
    const result = await deepCheck.startDeepCheck(userId, deepEmail.id, {
      allowUrlSubmission: false,
      allowFileUpload: false,
      behavioral: true,
      playbook: true,
    });
    assert(result.playbookRunId, "investigation started");
    const driven = await orchestrator.drivePlaybookRun(
      result.playbookRunId,
      Date.now() + 900_000,
    );
    const finished = await prisma.playbookRun.findUnique({
      where: { id: result.playbookRunId },
    });
    assert(
      ["COMPLETED", "COMPLETED_WITH_GAPS"].includes(finished.status),
      `investigation finished (${finished.status}, ${JSON.stringify(driven)})`,
    );
    await labels.markLabelPending(deepEmail.id);
    await labels.syncEmailLabel(userId, deepEmail.id);
    const fullReads = fake.seen.filter(
      (item) => item.query.format?.[0] === "full",
    );
    assert.equal(fullReads.length, 1, "only the Deep Checked message was read");
    assert(fullReads[0].path.endsWith("/messages/msg-deep"));
    // An uploaded EML file, Basic Analysis only (no Deep Check yet).
    const eml = await storeEmlUpload(
      userId,
      new File(
        [
          [
            "From: IT Helpdesk <helpdesk@example.net>",
            "To: student@example.test",
            "Subject: Mailbox quota exceeded - action required",
            `Message-ID: <${randomBytes(6).toString("hex")}@example.net>`,
            `Date: ${new Date().toUTCString()}`,
            "Content-Type: text/plain",
            "",
            `Your mailbox is full. Verify your password today. ${CANARY}`,
          ].join("\r\n"),
        ],
        "quota.eml",
      ),
    );
    await tier.runBasic(() => basic.runBasicBatch(userId, [eml.id]));

    // ---- Start the production build ----
    server = spawn(
      "npx",
      ["next", "start", "-p", String(PORT), "-H", "127.0.0.1"],
      {
        env: { ...process.env, ...env, NODE_ENV: "production" },
        stdio: ["ignore", "pipe", "pipe"],
        // Own process group, so the whole server tree is stopped at the end.
        detached: true,
      },
    );
    const logPath = process.env.E2E_SERVER_LOG;
    const log = (chunk: Buffer) => {
      if (logPath) appendFileSync(logPath, chunk);
    };
    server.stdout?.on("data", log);
    server.stderr?.on("data", log);
    for (let i = 0; i < 60; i++) {
      try {
        if ((await fetch(`${ORIGIN}/demo`)).ok) break;
      } catch {
        /* not up yet */
      }
      await new Promise((resolve) => setTimeout(resolve, 500));
    }

    const gmailCallsBeforeBrowsing = fake.seen.length;
    const browser = await ENGINE.launch();
    const errors: string[] = [];
    const open = async (options: Parameters<typeof browser.newContext>[0]) => {
      const context = await browser.newContext(options);
      await context.addCookies([
        {
          name: "authjs.session-token",
          value: sessionToken,
          url: ORIGIN,
          httpOnly: true,
        },
      ]);
      const page = await context.newPage();
      page.on("pageerror", (error) => errors.push(error.message));
      page.on("console", (message) => {
        if (message.type() === "error") errors.push(message.text());
      });
      return page;
    };
    const shot = (page: Page, name: string, full = false) =>
      page.screenshot({ path: `${OUT}/${name}.png`, fullPage: full });
    const desktop = {
      viewport: { width: 1440, height: 1000 },
      deviceScaleFactor: 2,
    };

    const emails = await prisma.storedEmail.findMany({ where: { userId } });
    const byMessage = (id: string) =>
      emails.find(
        (item: { gmailMessageId: string | null }) => item.gmailMessageId === id,
      )!;

    // Workspace: two-tier email list.
    let page = await open(desktop);
    await page.goto(`${ORIGIN}/#emails`, { waitUntil: "domcontentloaded" });
    await page.getByRole("columnheader", { name: "Basic Analysis" }).waitFor();
    await shot(page, "01-email-list-two-tier");
    const table = page.locator("table");
    assert(
      await table.getByText("Preliminary · metadata only").first().isVisible(),
    );
    assert(
      await table
        .locator(".gmail-chip", { hasText: "High Risk" })
        .first()
        .isVisible(),
    );
    assert(
      await table
        .locator(".badge", { hasText: "Deep Checked" })
        .first()
        .isVisible(),
    );
    assert(
      await table
        .locator(".gmail-chip", { hasText: "Deep Checked" })
        .first()
        .isVisible(),
    );

    // Settings: separate consents and statuses.
    await page.goto(`${ORIGIN}/#settings`, { waitUntil: "domcontentloaded" });
    const privacy = page.locator("#privacy");
    await privacy.waitFor();
    for (const title of [
      "Automatic Gmail monitoring",
      "Sender reputation lookups",
      "Gmail security labels",
      "AI processing in Deep Checks",
      "Sensitive external scans",
    ])
      assert(
        await privacy.getByText(title, { exact: true }).isVisible(),
        title,
      );
    await privacy.screenshot({
      path: `${OUT}/02-settings-privacy-consents.png`,
    });

    // Basic Analysis only (metadata): preliminary result and Run Deep Check.
    await page.goto(`${ORIGIN}/emails/${byMessage("msg-phish").id}`, {
      waitUntil: "domcontentloaded",
    });
    await page.getByRole("heading", { name: "Basic Analysis" }).waitFor();
    assert(
      await page.getByText("AUTOMATIC · METADATA ONLY · NO AI").isVisible(),
    );
    assert(await page.getByText("Not verified (needs the body)").isVisible());
    const runButton = page.getByRole("button", { name: /Run Deep Check/ });
    assert(await runButton.isDisabled(), "needs explicit authorization first");
    assert(
      await page.getByText("The body has not been fetched").isVisible(),
      "no content shown without a Deep Check",
    );
    await shot(page, "03-basic-analysis-only");
    await page
      .locator(".tier-grid")
      .screenshot({ path: `${OUT}/04-two-tier-cards.png` });

    // After a Deep Check: summary and the Phase 6 investigation dashboard.
    await page.goto(`${ORIGIN}/emails/${byMessage("msg-deep").id}`, {
      waitUntil: "domcontentloaded",
    });
    await shot(page, "05-after-deep-check", true);
    await page
      .locator(".tier-badges .badge", { hasText: "Deep Checked" })
      .waitFor();
    assert(await page.getByText("View the full investigation").isVisible());
    assert(await page.locator("#investigation").count());
    await shot(page, "05-after-deep-check");
    await page
      .locator('[aria-labelledby="playbook-title"]')
      .screenshot({ path: `${OUT}/06-deep-check-investigation.png` });

    // Phase 6.4: the verdict is shown while the documentation stage is still
    // running (state simulated on the finished run, then restored).
    const deepRun = await prisma.playbookRun.findFirst({
      where: { storedEmailId: byMessage("msg-deep").id },
      orderBy: { createdAt: "desc" },
    });
    assert(deepRun.verdictAt, "verdict published when the verdict stage ended");
    await prisma.playbookRun.update({
      where: { id: deepRun.id },
      data: {
        status: "RUNNING",
        activeKey: deepRun.storedEmailId,
        completedAt: null,
      },
    });
    await page.goto(`${ORIGIN}/emails/${byMessage("msg-deep").id}`, {
      waitUntil: "domcontentloaded",
    });
    await page
      .locator(".tier-badges .badge", {
        hasText: "Verdict ready · report in progress",
      })
      .waitFor();
    assert(await page.getByText("Verdict ready.").isVisible());
    const out64 = PRIMARY ? "docs/screenshots/phase6.4" : OUT;
    mkdirSync(out64, { recursive: true });
    await page.screenshot({
      path: `${out64}/01-verdict-ready-report-pending.png`,
    });
    await prisma.playbookRun.update({
      where: { id: deepRun.id },
      data: {
        status: deepRun.status,
        activeKey: null,
        completedAt: deepRun.completedAt,
      },
    });

    const gmailCallsDuringBrowsing =
      fake.seen.length - gmailCallsBeforeBrowsing;

    // Run a Deep Check from the browser (uploaded file: no Gmail call).
    await page.goto(`${ORIGIN}/emails/${eml.id}`, {
      waitUntil: "domcontentloaded",
    });
    await page.getByLabel(/I authorize MailShield to read/).check();
    const button = page.getByRole("button", { name: /Run Deep Check/ });
    assert(await button.isEnabled());
    // First submission: React's handler runs (pending state) but the
    // navigation is cancelled, so the pending state can be captured.
    await page.evaluate(() =>
      document.addEventListener("submit", (event) => event.preventDefault(), {
        once: true,
      }),
    );
    await button.click();
    const pending = page.getByRole("button", { name: /Running Deep Check/ });
    await pending.waitFor();
    assert(await pending.isDisabled(), "no double submission while running");
    await page
      .locator(".tier-deep")
      .screenshot({ path: `${OUT}/07-deep-check-running.png` });
    // Real submission.
    await page.reload({ waitUntil: "domcontentloaded" });
    await page.getByLabel(/I authorize MailShield to read/).check();
    await Promise.all([
      page.waitForURL(/notice=deep-check-/, { timeout: 120_000 }),
      page.getByRole("button", { name: /Run Deep Check/ }).click(),
    ]);
    await page
      .getByText(/Deep Check (started|completed)/)
      .first()
      .waitFor();
    const state = page.locator(".tier-badges .badge", {
      hasText: /Deep Check in progress|Deep Checked/,
    });
    assert(await state.count(), "the page shows the Deep Check state");
    await shot(page, "08-deep-check-result-notice");

    // Mobile layout.
    // Firefox has no mobile emulation (isMobile); it gets the phone viewport.
    page = await open(
      BROWSER === "firefox"
        ? { viewport: { width: 390, height: 844 }, deviceScaleFactor: 3 }
        : { ...devices["iPhone 13"] },
    );
    await page.goto(`${ORIGIN}/emails/${byMessage("msg-phish").id}`, {
      waitUntil: "domcontentloaded",
    });
    const width = await page.evaluate(
      () => document.documentElement.scrollWidth,
    );
    assert(width <= 390, `no horizontal scroll (${width})`);
    await shot(page, "09-mobile-basic-analysis");
    await page.goto(`${ORIGIN}/#settings`, { waitUntil: "domcontentloaded" });
    await page
      .locator("#privacy")
      .screenshot({ path: `${OUT}/10-mobile-privacy-consents.png` });

    // ---- Phase 7: accessibility (axe-core, WCAG 2.1 A/AA) ----
    const accessibility: Record<string, unknown[]> = {};
    const scan = async (name: string, target: Page, url: string) => {
      await target.goto(url, { waitUntil: "domcontentloaded" });
      await target.waitForTimeout(300);
      const result = await new AxeBuilder({ page: target })
        .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
        .analyze();
      accessibility[name] = result.violations.map((violation) => ({
        id: violation.id,
        impact: violation.impact,
        help: violation.help,
        nodes: violation.nodes.length,
        targets: violation.nodes.slice(0, 12).map((node) => ({
          target: node.target.join(" "),
          // Colour data for contrast findings (foreground, background, ratio).
          data: (node.any?.[0]?.data ?? null) as unknown,
        })),
      }));
    };
    const deskPage = await open(desktop);
    await scan("desktop: email list", deskPage, `${ORIGIN}/#emails`);
    await scan("desktop: settings", deskPage, `${ORIGIN}/#settings`);
    await scan(
      "desktop: Basic only",
      deskPage,
      `${ORIGIN}/emails/${byMessage("msg-phish").id}`,
    );
    await scan(
      "desktop: after Deep Check",
      deskPage,
      `${ORIGIN}/emails/${byMessage("msg-deep").id}`,
    );
    await scan(
      "desktop: investigation demo",
      deskPage,
      `${ORIGIN}/demo/investigation`,
    );
    await scan("mobile: email list", page, `${ORIGIN}/#emails`);
    await scan(
      "mobile: after Deep Check",
      page,
      `${ORIGIN}/emails/${byMessage("msg-deep").id}`,
    );
    mkdirSync("evaluation/benchmarks/phase7", { recursive: true });
    writeFileSync(
      PRIMARY
        ? "evaluation/benchmarks/phase7/accessibility.json"
        : `evaluation/benchmarks/phase7/accessibility-${BROWSER}.json`,
      `${JSON.stringify(accessibility, null, 2)}\n`,
    );
    const serious = Object.entries(accessibility).flatMap(([pageName, list]) =>
      (list as { id: string; impact: string; nodes: number }[])
        .filter(
          (item) => item.impact === "serious" || item.impact === "critical",
        )
        .map(
          (item) => `${pageName}: ${item.id} (${item.impact}, ${item.nodes})`,
        ),
    );
    console.log(JSON.stringify({ accessibilitySeriousOrCritical: serious }));
    assert.deepEqual(
      serious,
      [],
      "no serious or critical accessibility violations",
    );
    const browserVersion = browser.version();
    await browser.close();

    // ---- Privacy checks ----
    assert.equal(
      gmailCallsDuringBrowsing,
      0,
      "viewing pages made no Gmail call",
    );
    assert.equal(
      fake.seen.filter((item) => item.query.format?.[0] === "full").length,
      1,
      "content was read only for the one Deep Checked Gmail message",
    );
    assert.equal(
      await prisma.deepCheckAuthorization.count({ where: { userId } }),
      2,
      "two user-started Deep Checks, nothing automatic",
    );
    assert.deepEqual(errors, [], "no browser errors");
    if (!PRIMARY)
      writeFileSync(
        `evaluation/benchmarks/phase7/browser-${BROWSER}.json`,
        `${JSON.stringify(
          {
            tier: "AUTOMATED (local production build, fake Gmail, local database)",
            browser: BROWSER,
            version: browserVersion,
            result: "PASS",
            pagesChecked: Object.keys(accessibility).length,
            accessibilityViolations: Object.values(accessibility).flat().length,
            browserErrors: errors.length,
            gmailCallsDuringBrowsing,
          },
          null,
          2,
        )}\n`,
      );
    console.log(
      JSON.stringify({
        result: "PASS",
        browser: BROWSER,
        screenshots: OUT,
        gmailRequests: fake.seen.length,
        gmailCallsDuringBrowsing,
      }),
    );
  } finally {
    if (server?.pid)
      try {
        process.kill(-server.pid, "SIGTERM");
      } catch {
        /* already stopped */
      }
    fake.server.close();
    await prisma.user.delete({ where: { id: userId } }).catch(() => {});
    await prisma.$disconnect();
  }
}

main().then(
  () => process.exit(0),
  (error) => {
    console.error(error);
    process.exit(1);
  },
);
