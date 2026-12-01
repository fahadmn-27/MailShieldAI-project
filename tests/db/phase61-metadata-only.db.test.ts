import test from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { loadServerModules, skipReason, uniqueId } from "./helpers";

/*
 * Phase 6.5: the website Gmail integration (monitoring, import, labels,
 * website Gmail Deep Check) is dormant by default. These tests cover that
 * preserved implementation in its explicitly re-activated mode, so it stays
 * correct for future activation. Assertions are unchanged. The dormant
 * default is tested in tests/db/phase65-least-privilege.db.test.ts.
 */
process.env.GMAIL_MONITORING_ENABLED = "true";
process.env.GMAIL_RESTRICTED_SCOPES_VERIFIED = "true";

/*
 * Phase 6.1: automatic analysis never accesses email content.
 *
 * A local fake Gmail server answers every Gmail call made by the automatic
 * path (push → metadata sync → Basic Analysis). It deliberately returns more
 * than it was asked for: a snippet, MIME parts, and a body, all containing a
 * unique canary string. The test then proves that no content request was
 * made, no AI provider was called, nothing escalated to a Deep Check, and the
 * canary appears nowhere in the database.
 */

/* eslint-disable @typescript-eslint/no-explicit-any */
const CANARY = `CANARY-${uniqueId("body")}`;
const b64 = (text: string) => Buffer.from(text).toString("base64url");

type Seen = { method: string; path: string; query: Record<string, string[]> };

function fakeGmail(
  messageHeaders: { name: string; value: string }[],
  options: { historyStatus?: number } = {},
) {
  const seen: Seen[] = [];
  const server: Server = createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const query: Record<string, string[]> = {};
    for (const [key, value] of url.searchParams)
      (query[key] ??= []).push(value);
    seen.push({ method: req.method ?? "", path: url.pathname, query });
    res.setHeader("content-type", "application/json");
    if (url.pathname.endsWith("/users/me/history")) {
      if (options.historyStatus === 404) {
        res.statusCode = 404;
        return res.end(
          JSON.stringify({ error: { code: 404, message: "history expired" } }),
        );
      }
      return res.end(
        JSON.stringify({
          history: [
            {
              messagesAdded: [
                { message: { id: "msg-canary-1", labelIds: ["INBOX"] } },
              ],
            },
          ],
          historyId: "200",
        }),
      );
    }
    if (url.pathname.endsWith("/users/me/profile"))
      return res.end(
        JSON.stringify({ emailAddress: "x@example.test", historyId: "300" }),
      );
    if (url.pathname.endsWith("/users/me/messages"))
      return res.end(
        JSON.stringify({
          messages: [{ id: "msg-canary-1", threadId: "t1" }],
          // Over-answers: a list response never carries content, but try.
          snippet: CANARY,
        }),
      );
    if (url.pathname.endsWith("/users/me/messages/msg-canary-1"))
      // Over-answers on purpose: snippet, parts, and body with the canary.
      return res.end(
        JSON.stringify({
          id: "msg-canary-1",
          threadId: "t1",
          labelIds: ["INBOX"],
          snippet: `${CANARY} snippet`,
          raw: b64(`${CANARY} raw MIME`),
          internalDate: String(Date.now()),
          payload: {
            mimeType: "multipart/mixed",
            headers: [
              ...messageHeaders,
              { name: "X-Body-Leak", value: CANARY },
            ],
            body: { data: b64(`${CANARY} top body`) },
            parts: [
              {
                mimeType: "text/plain",
                body: { data: b64(`${CANARY} https://canary.example/login`) },
              },
              {
                mimeType: "application/pdf",
                filename: `${CANARY}.pdf`,
                body: { attachmentId: "att-1", size: 100 },
              },
            ],
          },
        }),
      );
    res.statusCode = 404;
    res.end(JSON.stringify({ error: { code: 404, message: "not found" } }));
  });
  return new Promise<{ server: Server; seen: Seen[]; root: string }>(
    (resolve) =>
      server.listen(0, "127.0.0.1", () =>
        resolve({
          server,
          seen,
          root: `http://127.0.0.1:${(server.address() as { port: number }).port}/`,
        }),
      ),
  );
}

/** Every Gmail request must be metadata-only. */
function assertMetadataOnly(seen: Seen[]) {
  for (const request of seen) {
    assert(!request.path.includes("/attachments"), request.path);
    assert.notEqual(request.query.format?.[0], "full");
    assert.notEqual(request.query.format?.[0], "raw");
    assert.notEqual(request.method, "DELETE");
    assert(
      !/\/(trash|send|drafts|import|insert|batchDelete)/.test(request.path),
    );
  }
  for (const request of seen.filter((item) =>
    /\/messages\/[^/]+$/.test(item.path),
  )) {
    assert(
      ["metadata", "minimal"].includes(request.query.format?.[0] ?? ""),
      `format ${request.query.format}`,
    );
    const fields = request.query.fields?.[0] ?? "";
    assert(fields && !/snippet|parts|raw|body/.test(fields), fields);
    assert(!(request.query.metadataHeaders ?? []).includes("X-Body-Leak"));
  }
}

/** Captures every console line and every global-fetch request. */
function captureOutputs() {
  const lines: string[] = [];
  const egress: string[] = [];
  const original = {
    log: console.log,
    error: console.error,
    warn: console.warn,
    info: console.info,
    fetch: globalThis.fetch,
  };
  for (const level of ["log", "error", "warn", "info"] as const)
    console[level] = (...args: unknown[]) => {
      lines.push(
        args.map((item) => JSON.stringify(item) ?? String(item)).join(" "),
      );
    };
  globalThis.fetch = (async (input: unknown, init?: RequestInit) => {
    egress.push(
      `${String(input instanceof Request ? input.url : input)} ${String(init?.body ?? "")}`,
    );
    throw new Error("EGRESS_BLOCKED_IN_TEST");
  }) as typeof fetch;
  return {
    lines,
    egress,
    restore() {
      Object.assign(console, {
        log: original.log,
        error: original.error,
        warn: original.warn,
        info: original.info,
      });
      globalThis.fetch = original.fetch;
    },
  };
}

const PHISHING_HEADERS = [
  { name: "From", value: '"PayPal Support" <alerts@paypa1-security.example>' },
  { name: "Reply-To", value: "collect@other-domain.example" },
  { name: "Return-Path", value: "<bounce@third.example>" },
  { name: "To", value: "victim@example.com" },
  { name: "Subject", value: "URGENT: verify your password now" },
  { name: "Date", value: new Date().toUTCString() },
  {
    name: "Authentication-Results",
    value:
      "mx.google.com; spf=fail smtp.mailfrom=third.example; dkim=fail; dmarc=fail",
  },
  {
    name: "Received",
    value:
      "from mail.third.example (mail.third.example [45.155.205.233]) by mx.google.com; Mon, 30 Nov 2026 10:00:00 +0000",
  },
  {
    name: "DKIM-Signature",
    value: "v=1; a=rsa-sha256; d=third.example; s=sel; bh=BODYHASH; b=SIG",
  },
];

async function monitoredUser(
  prisma: any,
  encryptSecret: (v: string) => string,
) {
  const userId = uniqueId("user");
  await prisma.user.create({
    data: {
      id: userId,
      email: `${userId}@example.test`,
      analysisEnabled: true, // AI consent on: still no AI call automatically
      threatIntelLookupsEnabled: false,
    },
  });
  await prisma.gmailConnection.create({
    data: {
      userId,
      mailboxEmail: `${userId}@example.test`,
      accessTokenEncrypted: encryptSecret("fake-access-token"),
      refreshTokenEncrypted: encryptSecret("fake-refresh-token"),
      tokenExpiresAt: new Date(Date.now() + 3_600_000),
      status: "CONNECTED",
      historyId: "100",
      monitoringEnabled: true,
      grantedScopes: "https://www.googleapis.com/auth/gmail.readonly",
    },
  });
  // A legacy (pre-6.1) email whose plain-text body holds the canary. It must
  // stay out of automatic processing.
  const connection = await prisma.gmailConnection.findUnique({
    where: { userId },
  });
  const legacy = await prisma.storedEmail.create({
    data: {
      userId,
      source: "GMAIL",
      gmailConnectionId: connection.id,
      gmailMessageId: "legacy-1",
      sender: "Old <old@legacy.example>",
      subject: "Legacy message",
      recipients: {},
      plainTextBody: `${CANARY} legacy body https://legacy-canary.example`,
      extractedLinks: [{ url: "https://legacy-canary.example" }],
      selectedHeaders: {},
      expiresAt: new Date(Date.now() + 86_400_000),
    },
  });
  return { userId, legacyId: legacy.id };
}

function setEnv(values: Record<string, string>) {
  const saved: Record<string, string | undefined> = {};
  for (const [key, value] of Object.entries(values)) {
    saved[key] = process.env[key];
    process.env[key] = value;
  }
  return () => {
    for (const [key, value] of Object.entries(saved))
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
  };
}

async function canaryHits(prisma: any, allowed: string[] = []) {
  const columns: { table_name: string; column_name: string }[] =
    await prisma.$queryRawUnsafe(
      `SELECT table_name, column_name FROM information_schema.columns
       WHERE table_schema = 'public' AND data_type IN ('text','jsonb','character varying','ARRAY')`,
    );
  const hits: string[] = [];
  for (const { table_name, column_name } of columns) {
    const rows: { n: bigint }[] = await prisma.$queryRawUnsafe(
      `SELECT count(*) AS n FROM "${table_name}" WHERE "${column_name}"::text LIKE $1`,
      `%${CANARY}%`,
    );
    if (
      Number(rows[0].n) > 0 &&
      !allowed.includes(`${table_name}.${column_name}`)
    )
      hits.push(`${table_name}.${column_name}`);
  }
  return hits;
}

const LEGACY_COLUMNS = [
  "StoredEmail.plainTextBody",
  "StoredEmail.extractedLinks",
];

test(
  "automatic push processing is metadata-only: no content request, log, cache, response, AI call, or escalation",
  { skip: skipReason },
  async () => {
    const fake = await fakeGmail(PHISHING_HEADERS);
    const restoreEnv = setEnv({
      GMAIL_API_TEST_ROOT_URL: fake.root,
      GOOGLE_CLIENT_ID: process.env.GOOGLE_CLIENT_ID || "test-client",
      GOOGLE_CLIENT_SECRET: process.env.GOOGLE_CLIENT_SECRET || "test-secret",
      APP_URL: process.env.APP_URL || "http://127.0.0.1:3000",
    });
    const { load } = await loadServerModules();
    const { prisma } = await load("lib/db.ts");
    const { encryptSecret } = await load("lib/token-crypto.ts");
    const monitor = await load("lib/gmail/monitor.ts");
    const basic = await load("lib/basic/service.ts");
    const tier = await load("lib/tier-context.ts");
    const risk = await load("lib/risk/service.ts");
    const orchestrator = await load("lib/playbook/orchestrator.ts");
    const { userId, legacyId } = await monitoredUser(prisma, encryptSecret);
    const out = captureOutputs();
    try {
      const result = await monitor.processMailbox(userId, "PUSH");
      // Automatic backlog analysis also covers the legacy row (metadata only).
      await tier.runBasic(() => basic.runBasicBatch(userId));
      out.restore();
      assert.equal(result.imported, 1);

      // Gmail saw only metadata requests.
      assert(
        fake.seen.some((item) => /\/messages\/msg-canary-1$/.test(item.path)),
      );
      assertMetadataOnly(fake.seen);
      // No AI provider, threat-intelligence, or other outbound call.
      assert.deepEqual(out.egress, []);
      // No log line carries the canary.
      assert(
        !out.lines.some((line) => line.includes(CANARY)),
        out.lines.join("\n"),
      );

      const email = await prisma.storedEmail.findFirst({
        where: { userId, gmailMessageId: "msg-canary-1" },
        include: {
          basicAssessments: true,
          reports: true,
          playbookRuns: true,
          content: true,
          deepCheckAuthorizations: true,
          attachments: true,
        },
      });
      assert.equal(email.plainTextBody, null);
      assert.deepEqual(email.extractedLinks, []);
      assert.equal(email.content, null);
      assert.equal(email.attachments.length, 0);
      assert.equal(email.reports.length, 0, "no Behavioral AI report");
      assert.equal(email.playbookRuns.length, 0, "no Playbook run");
      assert.equal(email.deepCheckAuthorizations.length, 0, "no Deep Check");
      assert.equal(email.basicAssessments.length, 1);
      const assessment = email.basicAssessments[0].assessment;
      assert.equal(assessment.preliminary, true);
      assert.equal(assessment.tier, "BASIC_METADATA");
      assert(["HIGH_RISK", "SUSPICIOUS"].includes(assessment.classification));
      assert.equal(assessment.authentication.dkim.verified, "NOT_VERIFIED");
      assert(
        assessment.lookups.every(
          (item: any) =>
            item.status === "NOT_PERFORMED" &&
            item.reason === "CONSENT_REQUIRED",
        ),
        "no lookups without consent",
      );
      const dkim = email.rawHeaders.headers.find(
        (item: any) => item.name === "DKIM-Signature",
      );
      assert.equal(dkim.value, "d=third.example; s=sel", "body hash dropped");

      // The legacy plain-text row got a metadata-only assessment and nothing
      // derived from its body.
      const legacyBasic = await prisma.basicAssessment.findFirst({
        where: { storedEmailId: legacyId },
      });
      assert(legacyBasic, "legacy row analyzed from metadata");
      assert.equal(
        await prisma.deepCheckAuthorization.count({ where: { userId } }),
        0,
      );

      // Data behind the API responses: metadata-only and labelled as such.
      const computed = await risk.computeRiskAssessment(userId, email.id);
      assert.equal(computed.assessment.coverage, "METADATA_ONLY");
      assert(!JSON.stringify(computed).includes(CANARY));
      const legacyRisk = await risk.computeRiskAssessment(userId, legacyId);
      assert.equal(legacyRisk.assessment.coverage, "METADATA_ONLY");
      assert(
        !JSON.stringify(legacyRisk).includes(CANARY),
        "legacy body not used outside a Deep Check",
      );
      assert.equal(
        await orchestrator.latestPlaybookRunForEmail(userId, email.id),
        null,
      );

      // The canary is nowhere in the database except the legacy columns it
      // was seeded into (records, caches, assessments, events included).
      assert.deepEqual(await canaryHits(prisma, LEGACY_COLUMNS), []);
    } finally {
      out.restore();
      restoreEnv();
      fake.server.close();
      await prisma.user.delete({ where: { id: userId } }).catch(() => {});
    }
  },
);

test(
  "the maintenance background job recovers an expired history ID with metadata only",
  { skip: skipReason },
  async () => {
    const fake = await fakeGmail(PHISHING_HEADERS, { historyStatus: 404 });
    const secret = "m".repeat(40);
    const restoreEnv = setEnv({
      GMAIL_API_TEST_ROOT_URL: fake.root,
      GOOGLE_CLIENT_ID: process.env.GOOGLE_CLIENT_ID || "test-client",
      GOOGLE_CLIENT_SECRET: process.env.GOOGLE_CLIENT_SECRET || "test-secret",
      APP_URL: process.env.APP_URL || "http://127.0.0.1:3000",
      MONITORING_CRON_SECRET: secret,
      PLAYBOOK_ENABLED: "true",
    });
    const { load } = await loadServerModules();
    const { prisma } = await load("lib/db.ts");
    const { encryptSecret } = await load("lib/token-crypto.ts");
    const route = await load("app/api/gmail/maintenance/route.ts");
    const { userId } = await monitoredUser(prisma, encryptSecret);
    const out = captureOutputs();
    try {
      const response = await route.POST(
        new Request("http://127.0.0.1:3000/api/gmail/maintenance", {
          method: "POST",
          headers: { authorization: `Bearer ${secret}` },
        }),
      );
      out.restore();
      assert.equal(response.status, 200);
      const body = await response.json();
      assert(body.synced >= 1, JSON.stringify(body));
      assert(
        !JSON.stringify(body).includes(CANARY),
        "no canary in the API response",
      );
      // Recovery path: history 404, then a metadata-only re-list.
      assert(fake.seen.some((item) => item.path.endsWith("/history")));
      assert(fake.seen.some((item) => item.path.endsWith("/messages")));
      assertMetadataOnly(fake.seen);
      assert.deepEqual(out.egress, []);
      assert(!out.lines.some((line) => line.includes(CANARY)));
      const connection = await prisma.gmailConnection.findUnique({
        where: { userId },
      });
      assert.equal(connection.lastErrorCode, "HISTORY_RECOVERED");
      assert.equal(connection.historyId, "300", "new checkpoint saved");
      const email = await prisma.storedEmail.findFirst({
        where: { userId, gmailMessageId: "msg-canary-1" },
        include: { basicAssessments: true, content: true, playbookRuns: true },
      });
      assert.equal(email.basicAssessments.length, 1);
      assert.equal(email.content, null);
      assert.equal(email.playbookRuns.length, 0);
      assert.equal(
        await prisma.deepCheckAuthorization.count({ where: { userId } }),
        0,
      );
      assert.deepEqual(await canaryHits(prisma, LEGACY_COLUMNS), []);
    } finally {
      out.restore();
      restoreEnv();
      fake.server.close();
      await prisma.user.delete({ where: { id: userId } }).catch(() => {});
    }
  },
);

test(
  "content and AI paths refuse to run outside a Deep Check, and authorizations are owner-bound",
  { skip: skipReason },
  async () => {
    const { load } = await loadServerModules();
    const { prisma } = await load("lib/db.ts");
    const tier = await load("lib/tier-context.ts");
    const content = await load("lib/email-content.ts");
    const { analyzeStoredEmail } = await load("lib/analysis/analyze.ts");
    const { loadRawMessage } = await load("lib/raw-message.ts");
    const authz = await load("lib/deep-check/authorization.ts");
    const { storeEmlUpload } = await load("lib/eml.ts");
    const owner = uniqueId("user");
    const other = uniqueId("user");
    await prisma.user.createMany({
      data: [
        { id: owner, email: `${owner}@example.test`, analysisEnabled: true },
        { id: other, email: `${other}@example.test` },
      ],
    });
    try {
      const email = await storeEmlUpload(
        owner,
        new File(
          [
            `From: a@sender.example\r\nTo: b@example.net\r\nSubject: t\r\nMessage-ID: <${uniqueId("m")}@x>\r\n\r\n${CANARY}`,
          ],
          "m.eml",
        ),
      );
      // Outside a Deep Check: refused.
      await assert.rejects(
        () => content.readEmailContentForDeepCheck(owner, email.id),
        /TIER_VIOLATION/,
      );
      await assert.rejects(
        () => analyzeStoredEmail(owner, email.id),
        /TIER_VIOLATION/,
      );
      await assert.rejects(
        () => loadRawMessage(owner, email.id),
        /TIER_VIOLATION/,
      );
      // Inside automatic work: even owner-view reads and Deep Check creation are refused.
      await assert.rejects(
        () =>
          tier.runBasic(() =>
            content.readEmailContentForOwner(owner, email.id),
          ),
        /TIER_VIOLATION/,
      );
      await assert.rejects(
        () =>
          tier.runBasic(() =>
            authz.createDeepCheckAuthorization(owner, email.id, {
              allowUrlSubmission: false,
              allowFileUpload: false,
            }),
          ),
        /DEEP_CHECK_REQUIRES_USER/,
      );
      // Another user cannot authorize this email; an authorization for one
      // email does not open another.
      await assert.rejects(
        () =>
          authz.createDeepCheckAuthorization(other, email.id, {
            allowUrlSubmission: false,
            allowFileUpload: false,
          }),
        /EMAIL_NOT_FOUND/,
      );
      const record = await authz.createDeepCheckAuthorization(owner, email.id, {
        allowUrlSubmission: false,
        allowFileUpload: false,
      });
      const read = await authz.withDeepCheck(
        record.id,
        { userId: owner, emailId: email.id },
        () => content.readEmailContentForDeepCheck(owner, email.id),
      );
      assert(read.plainTextBody.includes(CANARY));
      assert.equal(read.storage, "ENCRYPTED");
      await assert.rejects(
        () =>
          authz.withDeepCheck(
            record.id,
            { userId: other, emailId: email.id },
            async () => 1,
          ),
        /DEEP_CHECK_AUTHORIZATION_REQUIRED/,
      );
      // Expired and revoked authorizations stop working.
      await prisma.deepCheckAuthorization.update({
        where: { id: record.id },
        data: { revokedAt: new Date() },
      });
      await assert.rejects(
        () =>
          authz.withDeepCheck(
            record.id,
            { userId: owner, emailId: email.id },
            async () => 1,
          ),
        /DEEP_CHECK_AUTHORIZATION_REQUIRED/,
      );
      // The stored body is ciphertext only.
      const hits = await canaryHits(prisma);
      assert.deepEqual(hits, []);
    } finally {
      await prisma.user.deleteMany({ where: { id: { in: [owner, other] } } });
      await prisma.$disconnect();
    }
  },
);

test(
  "a Playbook run whose authorization is revoked stops instead of reading content",
  { skip: skipReason },
  async () => {
    const { load } = await loadServerModules();
    const { prisma } = await load("lib/db.ts");
    const orchestrator = await load("lib/playbook/orchestrator.ts");
    const authz = await load("lib/deep-check/authorization.ts");
    const { storeEmlUpload } = await load("lib/eml.ts");
    const userId = uniqueId("user");
    await prisma.user.create({
      data: { id: userId, email: `${userId}@example.test` },
    });
    try {
      const email = await storeEmlUpload(
        userId,
        new File(
          [
            `From: a@sender.example\r\nTo: b@example.net\r\nSubject: t\r\nMessage-ID: <${uniqueId("m")}@x>\r\n\r\nHello`,
          ],
          "m.eml",
        ),
      );
      await assert.rejects(
        () => orchestrator.startPlaybookRun(userId, email.id),
        /DEEP_CHECK_AUTHORIZATION_REQUIRED/,
        "no run without an authorization",
      );
      const record = await authz.createDeepCheckAuthorization(
        userId,
        email.id,
        {
          allowUrlSubmission: true,
          allowFileUpload: false,
        },
      );
      const { run } = await orchestrator.startPlaybookRun(
        userId,
        email.id,
        "USER",
        undefined,
        { authorizationId: record.id },
      );
      assert.equal(run.deepCheckAuthorizationId, record.id);
      assert.equal(
        run.allowUrlSubmission,
        true,
        "consent comes from the authorization",
      );
      await prisma.deepCheckAuthorization.update({
        where: { id: record.id },
        data: { revokedAt: new Date() },
      });
      const result = await orchestrator.advancePlaybookRun(run.id);
      assert.deepEqual(result, {
        state: "RUN_FAILED",
        errorCode: "DEEP_CHECK_AUTHORIZATION_REQUIRED",
      });
      const stages = await prisma.playbookStageRun.findMany({
        where: { runId: run.id, status: { not: "PENDING" } },
      });
      assert.equal(stages.length, 0, "no stage ran");
    } finally {
      await prisma.user.delete({ where: { id: userId } });
      await prisma.$disconnect();
    }
  },
);

test(
  "an authorization covers only the investigation the user asked for, once",
  { skip: skipReason },
  async () => {
    const { load } = await loadServerModules();
    const { prisma } = await load("lib/db.ts");
    const orchestrator = await load("lib/playbook/orchestrator.ts");
    const authz = await load("lib/deep-check/authorization.ts");
    const { storeEmlUpload } = await load("lib/eml.ts");
    const userId = uniqueId("user");
    await prisma.user.create({
      data: { id: userId, email: `${userId}@example.test` },
    });
    const none = { allowUrlSubmission: false, allowFileUpload: false };
    try {
      const upload = (tag: string) =>
        storeEmlUpload(
          userId,
          new File(
            [
              `From: a@sender.example\r\nTo: b@example.net\r\nSubject: ${tag}\r\nMessage-ID: <${uniqueId("m")}@x>\r\n\r\nHello`,
            ],
            `${tag}.eml`,
          ),
        );
      const first = await upload("one");
      const second = await upload("two");

      // Bound to its email: it cannot start an investigation of another one.
      const forFirst = await authz.createDeepCheckAuthorization(
        userId,
        first.id,
        none,
        "PLAYBOOK_ONLY",
      );
      await assert.rejects(
        () =>
          orchestrator.startPlaybookRun(userId, second.id, "USER", undefined, {
            authorizationId: forFirst.id,
          }),
        /DEEP_CHECK_AUTHORIZATION_REQUIRED/,
      );
      // One run per authorization: asking again while active returns it ...
      const { run } = await orchestrator.startPlaybookRun(
        userId,
        first.id,
        "USER",
        undefined,
        { authorizationId: forFirst.id },
      );
      const again = await orchestrator.startPlaybookRun(
        userId,
        first.id,
        "USER",
        undefined,
        { authorizationId: forFirst.id },
      );
      assert.equal(again.run.id, run.id);
      assert.equal(again.created, false);
      // ... and once it has ended, the same authorization starts nothing new.
      await orchestrator.cancelPlaybookRun(userId, run.id);
      await assert.rejects(
        () =>
          orchestrator.startPlaybookRun(userId, first.id, "USER", undefined, {
            authorizationId: forFirst.id,
          }),
        /DEEP_CHECK_AUTHORIZATION_USED/,
      );

      // Scope: an Analyze-only authorization cannot start the Playbook, and a
      // Playbook-only one cannot run the Behavioral AI.
      const analyzeOnly = await authz.createDeepCheckAuthorization(
        userId,
        second.id,
        none,
        "BEHAVIORAL_ONLY",
      );
      await assert.rejects(
        () =>
          orchestrator.startPlaybookRun(userId, second.id, "USER", undefined, {
            authorizationId: analyzeOnly.id,
          }),
        /DEEP_CHECK_AUTHORIZATION_USED/,
      );
      const playbookOnly = await authz.createDeepCheckAuthorization(
        userId,
        second.id,
        none,
        "PLAYBOOK_ONLY",
      );
      await assert.rejects(
        () =>
          authz.withDeepCheck(
            playbookOnly.id,
            { userId, emailId: second.id },
            () => authz.consumeBehavioral(userId, second.id),
          ),
        /DEEP_CHECK_AUTHORIZATION_USED/,
      );
      // The Behavioral AI is single use per authorization.
      await authz.withDeepCheck(
        analyzeOnly.id,
        { userId, emailId: second.id },
        () => authz.consumeBehavioral(userId, second.id),
      );
      await assert.rejects(
        () =>
          authz.withDeepCheck(
            analyzeOnly.id,
            { userId, emailId: second.id },
            () => authz.consumeBehavioral(userId, second.id),
          ),
        /DEEP_CHECK_AUTHORIZATION_USED/,
      );
    } finally {
      await prisma.user.delete({ where: { id: userId } });
    }
  },
);

test(
  "expiry or revocation in the middle of a Deep Check stops content reads, AI calls, and the next stage",
  { skip: skipReason },
  async () => {
    const { load } = await loadServerModules();
    const { prisma } = await load("lib/db.ts");
    const orchestrator = await load("lib/playbook/orchestrator.ts");
    const authz = await load("lib/deep-check/authorization.ts");
    const content = await load("lib/email-content.ts");
    const { loadRawMessage } = await load("lib/raw-message.ts");
    const { storeEmlUpload } = await load("lib/eml.ts");
    const { createAgentExecutors } = await load(
      "lib/playbook/agent/executor.ts",
    );
    const { ScriptedAnalystProvider } = await load(
      "lib/playbook/agent/providers/scripted.ts",
    );
    const { mockBackend } = await load("lib/playbook/tools/external.ts");
    const { PHISHING_PLAYBOOK } = await load("lib/playbook/definition.ts");
    const userId = uniqueId("user");
    await prisma.user.create({
      // AI consent: the test drives an AI-agent run.
      data: {
        id: userId,
        email: `${userId}@example.test`,
        analysisEnabled: true,
      },
    });
    const none = { allowUrlSubmission: false, allowFileUpload: false };
    try {
      const email = await storeEmlUpload(
        userId,
        new File(
          [
            `From: a@sender.example\r\nTo: b@example.net\r\nSubject: t\r\nMessage-ID: <${uniqueId("m")}@x>\r\n\r\n${CANARY}`,
          ],
          "m.eml",
        ),
      );
      // Inside an entered Deep Check, expiry takes effect immediately.
      const record = await authz.createDeepCheckAuthorization(
        userId,
        email.id,
        none,
      );
      await authz.withDeepCheck(
        record.id,
        { userId, emailId: email.id },
        async () => {
          assert(await content.readEmailContentForDeepCheck(userId, email.id));
          await prisma.deepCheckAuthorization.update({
            where: { id: record.id },
            data: { expiresAt: new Date(Date.now() - 1000) },
          });
          await assert.rejects(
            () => content.readEmailContentForDeepCheck(userId, email.id),
            /DEEP_CHECK_AUTHORIZATION_REQUIRED/,
          );
          await assert.rejects(
            () => loadRawMessage(userId, email.id),
            /DEEP_CHECK_AUTHORIZATION_REQUIRED/,
          );
          await assert.rejects(
            () => authz.consumeBehavioral(userId, email.id),
            /DEEP_CHECK_AUTHORIZATION_REQUIRED/,
          );
        },
      );

      // A running agent stops calling the model once the authorization is revoked.
      const live = await authz.createDeepCheckAuthorization(
        userId,
        email.id,
        none,
        "PLAYBOOK_ONLY",
      );
      const { run: firstRun } = await orchestrator.startPlaybookRun(
        userId,
        email.id,
        "USER",
        {
          engine: "AI_AGENT",
          agentProvider: "scripted",
          agentModel: "reference-policy-1",
          toolMode: "mock",
          reason: "TEST",
        },
        { authorizationId: live.id },
      );
      const { BASELINE_TUNING, OPTIMIZED_TUNING } = await load(
        "lib/playbook/agent/tuning.ts",
      );
      for (const tuning of [BASELINE_TUNING, OPTIMIZED_TUNING]) {
        const auth =
          tuning === BASELINE_TUNING
            ? live
            : await authz.createDeepCheckAuthorization(
                userId,
                email.id,
                none,
                "PLAYBOOK_ONLY",
              );
        const run =
          tuning === BASELINE_TUNING
            ? firstRun
            : (
                await orchestrator.startPlaybookRun(
                  userId,
                  email.id,
                  "USER",
                  {
                    engine: "AI_AGENT",
                    agentProvider: "scripted",
                    agentModel: "reference-policy-1",
                    toolMode: "mock",
                    reason: "TEST",
                  },
                  { authorizationId: auth.id },
                )
              ).run;
        const scripted = new ScriptedAnalystProvider();
        let modelCalls = 0;
        const revoking = {
          provider: scripted.provider,
          model: scripted.model,
          rates: scripted.rates,
          startSession(system: string, tools: unknown[]) {
            const session = scripted.startSession(system, tools as never);
            return {
              async next(input: unknown) {
                modelCalls++;
                const step = await session.next(input as never);
                // Revoke after the first model call of the run.
                await prisma.deepCheckAuthorization.update({
                  where: { id: auth.id },
                  data: { revokedAt: new Date() },
                });
                return step;
              },
            };
          },
        };
        const executors = createAgentExecutors(
          PHISHING_PLAYBOOK.stages,
          revoking,
          mockBackend(),
          undefined,
          tuning,
        );
        const firstStage = await orchestrator.advancePlaybookRun(run.id, {
          executors,
        });
        assert.equal(modelCalls, 1, "no model call after revocation");
        // Baseline: the stage needed more turns and stops. Optimized: the
        // stage's only turn (records and completion, no tool) was already
        // made before the revocation, so the stage may finish; the next
        // stage is refused either way.
        if (tuning === BASELINE_TUNING)
          assert.notEqual(firstStage.state, "STAGE_DONE");
        let next = await orchestrator.advancePlaybookRun(run.id, {
          executors,
          now: () => new Date(Date.now() + 3_600_000),
        });
        if (next.state === "STAGE_DONE")
          next = await orchestrator.advancePlaybookRun(run.id, {
            executors,
            now: () => new Date(Date.now() + 7_200_000),
          });
        assert.deepEqual(next, {
          state: "RUN_FAILED",
          errorCode: "DEEP_CHECK_AUTHORIZATION_REQUIRED",
        });
        assert.equal(modelCalls, 1, "the resumed stage made no model call");
      }
    } finally {
      await prisma.user.delete({ where: { id: userId } });
    }
  },
);
