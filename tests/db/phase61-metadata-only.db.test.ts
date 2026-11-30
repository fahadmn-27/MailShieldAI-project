import test from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { loadServerModules, skipReason, uniqueId } from "./helpers";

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

function fakeGmail(messageHeaders: { name: string; value: string }[]) {
  const seen: Seen[] = [];
  const server: Server = createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const query: Record<string, string[]> = {};
    for (const [key, value] of url.searchParams)
      (query[key] ??= []).push(value);
    seen.push({ method: req.method ?? "", path: url.pathname, query });
    res.setHeader("content-type", "application/json");
    if (url.pathname.endsWith("/users/me/history"))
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
    if (url.pathname.endsWith("/users/me/messages/msg-canary-1"))
      // Over-answers on purpose: snippet, parts, and body with the canary.
      return res.end(
        JSON.stringify({
          id: "msg-canary-1",
          threadId: "t1",
          labelIds: ["INBOX"],
          snippet: `${CANARY} snippet`,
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

async function canaryHits(prisma: any) {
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
    if (Number(rows[0].n) > 0) hits.push(`${table_name}.${column_name}`);
  }
  return hits;
}

test(
  "automatic push processing is metadata-only: no content request, no AI call, no escalation, no stored content",
  { skip: skipReason },
  async () => {
    const fake = await fakeGmail([
      {
        name: "From",
        value: '"PayPal Support" <alerts@paypa1-security.example>',
      },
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
    ]);
    const saved = {
      root: process.env.GMAIL_API_TEST_ROOT_URL,
      id: process.env.GOOGLE_CLIENT_ID,
      secret: process.env.GOOGLE_CLIENT_SECRET,
      app: process.env.APP_URL,
      fetch: globalThis.fetch,
    };
    process.env.GMAIL_API_TEST_ROOT_URL = fake.root;
    process.env.GOOGLE_CLIENT_ID ||= "test-client";
    process.env.GOOGLE_CLIENT_SECRET ||= "test-secret";
    process.env.APP_URL ||= "http://127.0.0.1:3000";
    // Any request through global fetch (AI providers, threat intelligence) is recorded and refused.
    const egress: string[] = [];
    globalThis.fetch = (async (input: unknown) => {
      egress.push(String(input instanceof Request ? input.url : input));
      throw new Error("EGRESS_BLOCKED_IN_TEST");
    }) as typeof fetch;

    const { load } = await loadServerModules();
    const { prisma } = await load("lib/db.ts");
    const { encryptSecret } = await load("lib/token-crypto.ts");
    const monitor = await load("lib/gmail/monitor.ts");
    const userId = uniqueId("user");
    try {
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

      const result = await monitor.processMailbox(userId, "PUSH");
      assert.equal(result.imported, 1);

      // 1. Only metadata requests reached Gmail.
      const gets = fake.seen.filter((item) => item.path.includes("/messages/"));
      assert(gets.length >= 1);
      for (const request of fake.seen) {
        assert(!request.path.includes("/attachments"), request.path);
        assert.notEqual(request.query.format?.[0], "full");
        assert.notEqual(request.query.format?.[0], "raw");
      }
      for (const request of gets) {
        assert.equal(request.query.format?.[0], "metadata");
        const fields = request.query.fields?.[0] ?? "";
        assert(
          fields && !fields.includes("snippet") && !fields.includes("parts"),
        );
        assert(!(request.query.metadataHeaders ?? []).includes("X-Body-Leak"));
      }

      // 2. No AI provider or other outbound call was made.
      assert.deepEqual(egress, []);

      // 3. Basic Analysis ran; nothing escalated to a Deep Check.
      const email = await prisma.storedEmail.findFirst({
        where: { userId },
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
      assert.equal(email.deepCheckAuthorizations.length, 0);
      assert.equal(email.basicAssessments.length, 1);
      const basic = email.basicAssessments[0].assessment;
      assert.equal(basic.preliminary, true);
      assert.notEqual(basic.classification, "LOW_RISK");
      assert(["HIGH_RISK", "SUSPICIOUS"].includes(basic.classification));
      assert(
        basic.lookups.every(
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

      // 4. The canary is nowhere in the database.
      assert.deepEqual(await canaryHits(prisma), []);
    } finally {
      globalThis.fetch = saved.fetch;
      process.env.GMAIL_API_TEST_ROOT_URL = saved.root;
      if (saved.root === undefined) delete process.env.GMAIL_API_TEST_ROOT_URL;
      fake.server.close();
      await prisma.user.delete({ where: { id: userId } }).catch(() => {});
      await prisma.$disconnect();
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
