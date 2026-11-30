import test from "node:test";
import assert from "node:assert/strict";
import { loadServerModules, skipReason, uniqueId } from "./helpers";
import {
  PHISHING_HEADERS,
  assertMetadataOnly,
  fakeGmail,
  type Seen,
} from "./fake-gmail";

/*
 * Phase 6.2: automatic Gmail monitoring against a local fake Gmail API and a
 * local token verifier. No Google Cloud resource or network call is used.
 */

/* eslint-disable @typescript-eslint/no-explicit-any */
const CANARY = `CANARY-${uniqueId("monitor")}`;
const ENDPOINT = "https://mailshield.example/api/gmail/pubsub";
const PUSH_SA = "gmail-push@mailshield-test.iam.gserviceaccount.com";
const SCHEDULER_SA = "scheduler@mailshield-test.iam.gserviceaccount.com";
const SCHEDULER_AUDIENCE = "https://mailshield.example/api/gmail/maintenance";
const SUBSCRIPTION = "projects/mailshield-test/subscriptions/gmail-push";
const CRON_SECRET = "c".repeat(40);

function env(root: string) {
  const values: Record<string, string> = {
    GMAIL_API_TEST_ROOT_URL: root,
    GOOGLE_CLIENT_ID: process.env.GOOGLE_CLIENT_ID || "test-client",
    GOOGLE_CLIENT_SECRET: process.env.GOOGLE_CLIENT_SECRET || "test-secret",
    APP_URL: process.env.APP_URL || "http://127.0.0.1:3000",
    GMAIL_PUBSUB_TOPIC: "projects/mailshield-test/topics/gmail",
    GMAIL_PUBSUB_SUBSCRIPTION: SUBSCRIPTION,
    GMAIL_PUBSUB_ENDPOINT: ENDPOINT,
    GMAIL_PUBSUB_AUDIENCE: ENDPOINT,
    GMAIL_PUBSUB_SERVICE_ACCOUNT: PUSH_SA,
    MONITORING_CRON_SECRET: CRON_SECRET,
    MONITORING_SCHEDULER_SERVICE_ACCOUNT: SCHEDULER_SA,
    MONITORING_SCHEDULER_AUDIENCE: SCHEDULER_AUDIENCE,
  };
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

/** Local stand-in for Google's signature check: maps test tokens to claims. */
const TOKENS: Record<string, Record<string, unknown>> = {
  "push-good": { aud: ENDPOINT, email: PUSH_SA },
  "push-wrong-account": { aud: ENDPOINT, email: "attacker@evil.example" },
  "push-wrong-audience": { aud: "https://other.example/", email: PUSH_SA },
  "scheduler-good": { aud: SCHEDULER_AUDIENCE, email: SCHEDULER_SA },
};
const fakeVerify = (async ({
  idToken,
  audience,
}: {
  idToken: string;
  audience: string;
}) => {
  const claims = TOKENS[idToken];
  if (!claims || claims.aud !== audience) throw new Error("bad token");
  return {
    getPayload: () => ({
      ...claims,
      email_verified: true,
      iss: "https://accounts.google.com",
    }),
  };
}) as never;

let modules: any = null;
async function load() {
  if (modules) return modules;
  const { load } = await loadServerModules();
  const pushAuth = await load("lib/gmail/push-auth.ts");
  pushAuth.setGoogleTokenVerifierForTests(fakeVerify);
  modules = {
    prisma: (await load("lib/db.ts")).prisma,
    encryptSecret: (await load("lib/token-crypto.ts")).encryptSecret,
    monitor: await load("lib/gmail/monitor.ts"),
    basic: await load("lib/basic/service.ts"),
    tier: await load("lib/tier-context.ts"),
    pubsub: await load("app/api/gmail/pubsub/route.ts"),
    maintenance: await load("app/api/gmail/maintenance/route.ts"),
  };
  return modules;
}

async function connectedUser(
  m: any,
  extra: Record<string, unknown> = {},
  withRefreshToken = true,
) {
  const userId = uniqueId("user");
  const mailbox = `${userId}@example.test`;
  await m.prisma.user.create({
    data: { id: userId, email: mailbox, analysisEnabled: true },
  });
  await m.prisma.gmailConnection.create({
    data: {
      userId,
      mailboxEmail: mailbox,
      accessTokenEncrypted: m.encryptSecret("fake-access-token"),
      // Without a refresh token the client cannot call Google's token endpoint.
      refreshTokenEncrypted: withRefreshToken
        ? m.encryptSecret("fake-refresh-token")
        : null,
      tokenExpiresAt: new Date(Date.now() + 3_600_000),
      status: "CONNECTED",
      historyId: "100",
      monitoringEnabled: true,
      watchExpiresAt: new Date(Date.now() + 5 * 24 * 3_600_000),
      watchRenewedAt: new Date(),
      grantedScopes: "https://www.googleapis.com/auth/gmail.readonly",
      ...extra,
    },
  });
  return { userId, mailbox };
}

function push(
  mailbox: string,
  historyId: string,
  options: {
    token?: string | null;
    messageId?: string;
    subscription?: string;
    contentType?: string;
    publishTime?: string;
    bodyOverride?: string;
    contentLength?: string;
  } = {},
) {
  const data = Buffer.from(
    JSON.stringify({ emailAddress: mailbox, historyId }),
  ).toString("base64");
  const body =
    options.bodyOverride ??
    JSON.stringify({
      subscription: options.subscription ?? SUBSCRIPTION,
      message: {
        messageId: options.messageId ?? uniqueId("pubsub"),
        data,
        publishTime: options.publishTime ?? new Date().toISOString(),
      },
    });
  const headers: Record<string, string> = {
    "content-type": options.contentType ?? "application/json",
  };
  if (options.token !== null)
    headers.authorization = `Bearer ${options.token ?? "push-good"}`;
  if (options.contentLength) headers["content-length"] = options.contentLength;
  return new Request(ENDPOINT.replace("https:", "http:"), {
    method: "POST",
    headers,
    body,
  });
}

/** Nothing escalated, nothing content-bearing was stored. */
async function assertNoEscalation(m: any, userId: string) {
  assert.equal(
    await m.prisma.deepCheckAuthorization.count({ where: { userId } }),
    0,
  );
  assert.equal(await m.prisma.playbookRun.count({ where: { userId } }), 0);
  assert.equal(await m.prisma.analysisReport.count({ where: { userId } }), 0);
  assert.equal(await m.prisma.emailContent.count({ where: { userId } }), 0);
  const rows = await m.prisma.storedEmail.findMany({ where: { userId } });
  for (const row of rows) {
    assert.equal(row.plainTextBody, null);
    assert(!JSON.stringify(row).includes(CANARY));
  }
}

function captureEgress() {
  const egress: string[] = [];
  const original = globalThis.fetch;
  globalThis.fetch = (async (input: unknown) => {
    egress.push(String(input instanceof Request ? input.url : input));
    throw new Error("EGRESS_BLOCKED_IN_TEST");
  }) as typeof fetch;
  return {
    egress,
    restore: () => {
      globalThis.fetch = original;
    },
  };
}

const gmailCalls = (seen: Seen[]) =>
  seen.filter((item) => item.path.includes("/gmail/v1/")).length;

test(
  "the push webhook authenticates, validates, deduplicates, and analyzes metadata only",
  { skip: skipReason },
  async () => {
    const fake = await fakeGmail({ canary: CANARY, headers: PHISHING_HEADERS });
    const restore = env(fake.root);
    const m = await load();
    const out = captureEgress();
    const { userId, mailbox } = await connectedUser(m);
    try {
      const POST = m.pubsub.POST;
      // Authentication: missing, wrong service account, wrong audience.
      assert.equal(
        (await POST(push(mailbox, "150", { token: null }))).status,
        401,
      );
      assert.equal(
        (await POST(push(mailbox, "150", { token: "push-wrong-account" })))
          .status,
        401,
      );
      assert.equal(
        (await POST(push(mailbox, "150", { token: "push-wrong-audience" })))
          .status,
        401,
      );
      // Validation: oversized, wrong subscription, wrong content type, bad JSON.
      assert.equal(
        (await POST(push(mailbox, "150", { contentLength: "100000" }))).status,
        413,
      );
      assert.equal(
        (
          await POST(
            push(mailbox, "150", {
              subscription: "projects/mailshield-test/subscriptions/other",
            }),
          )
        ).status,
        400,
      );
      assert.equal(
        (await POST(push(mailbox, "150", { contentType: "text/plain" })))
          .status,
        400,
      );
      assert.equal(
        (await POST(push(mailbox, "150", { bodyOverride: "{not json" })))
          .status,
        400,
      );
      assert.equal(
        gmailCalls(fake.seen),
        0,
        "rejected pushes never reach Gmail",
      );

      // Unknown mailbox: acknowledged so Pub/Sub does not retry forever.
      const unknown = await POST(push("nobody@example.test", "150"));
      assert.equal(unknown.status, 200);
      assert.equal((await unknown.json()).status, "UNKNOWN_MAILBOX");

      // A valid push syncs and runs Basic Analysis.
      const first = await POST(push(mailbox, "150", { messageId: "pubsub-1" }));
      assert.equal(first.status, 200);
      assert.equal((await first.json()).status, "COMPLETED");
      const calls = gmailCalls(fake.seen);
      // The same Pub/Sub message again: acknowledged as a duplicate, no Gmail call.
      const duplicate = await POST(
        push(mailbox, "150", { messageId: "pubsub-1" }),
      );
      assert.equal((await duplicate.json()).status, "DUPLICATE");
      // An older history ID in a new message: acknowledged, no Gmail call.
      const old = await POST(push(mailbox, "120", { messageId: "pubsub-2" }));
      assert.equal((await old.json()).status, "OLD");
      // A replayed, very old push: acknowledged, no Gmail call.
      const stale = await POST(
        push(mailbox, "999", {
          messageId: "pubsub-3",
          publishTime: new Date(Date.now() - 8 * 24 * 3_600_000).toISOString(),
        }),
      );
      assert.equal((await stale.json()).status, "STALE");
      assert.equal(gmailCalls(fake.seen), calls);

      const emails = await m.prisma.storedEmail.findMany({
        where: { userId },
        include: { basicAssessments: true },
      });
      assert.equal(emails.length, 1, "one email, despite repeated pushes");
      assert.equal(emails[0].basicAssessments.length, 1);
      const connection = await m.prisma.gmailConnection.findUnique({
        where: { userId },
      });
      assert.equal(connection.historyId, "200", "checkpoint advanced");
      assert(connection.lastNotificationAt);
      assertMetadataOnly(fake.seen);
      assert.deepEqual(out.egress, []);
      await assertNoEscalation(m, userId);
    } finally {
      out.restore();
      restore();
      fake.server.close();
      await m.prisma.user.delete({ where: { id: userId } }).catch(() => {});
    }
  },
);

test(
  "a Gmail rate limit backs off with Retry-After; pushes during backoff are deferred and recovered later",
  { skip: skipReason },
  async () => {
    const fake = await fakeGmail({
      canary: CANARY,
      headers: PHISHING_HEADERS,
      historyStatus: 429,
      historyRetryAfter: "600",
    });
    const restore = env(fake.root);
    const m = await load();
    const { userId, mailbox } = await connectedUser(m);
    try {
      const failed = await m.pubsub.POST(push(mailbox, "150"));
      assert.equal(failed.status, 503, "transient failure: Pub/Sub retries");
      const connection = await m.prisma.gmailConnection.findUnique({
        where: { userId },
      });
      assert.equal(connection.monitoringError, "GMAIL_RATE_LIMIT");
      assert.equal(connection.status, "CONNECTED");
      assert(
        connection.retryAfter.getTime() >= Date.now() + 590_000,
        "Retry-After respected",
      );
      assert.equal(connection.historyId, "100", "checkpoint not advanced");
      const before = gmailCalls(fake.seen);
      const deferred = await m.pubsub.POST(push(mailbox, "160"));
      assert.equal(deferred.status, 200);
      assert.equal((await deferred.json()).status, "DEFERRED");
      assert.equal(
        gmailCalls(fake.seen),
        before,
        "no Gmail call while backing off",
      );
      const status = await m.monitor.monitoringStatusFor(userId);
      assert.equal(status.health.status, "BACKING_OFF");
      assert.match(status.health.message, /GMAIL_RATE_LIMIT/);
      assertMetadataOnly(fake.seen);
      await assertNoEscalation(m, userId);
    } finally {
      restore();
      fake.server.close();
      await m.prisma.user.delete({ where: { id: userId } }).catch(() => {});
    }
  },
);

test(
  "an expired or revoked token stops monitoring and asks the user to reconnect",
  { skip: skipReason },
  async () => {
    const fake = await fakeGmail({
      canary: CANARY,
      headers: PHISHING_HEADERS,
      historyStatus: 401,
    });
    const restore = env(fake.root);
    const m = await load();
    const { userId, mailbox } = await connectedUser(m, {}, false);
    try {
      const response = await m.pubsub.POST(push(mailbox, "150"));
      assert.equal(response.status, 503);
      const connection = await m.prisma.gmailConnection.findUnique({
        where: { userId },
      });
      assert.equal(connection.status, "RECONNECT_REQUIRED");
      assert.equal(connection.monitoringEnabled, false);
      assert.equal(connection.watchExpiresAt, null);
      assert.equal(connection.monitoringError, "GMAIL_AUTH");
      // Later pushes are acknowledged and ignored; nothing retries the token.
      const before = gmailCalls(fake.seen);
      const later = await m.pubsub.POST(push(mailbox, "160"));
      assert.equal((await later.json()).status, "IGNORED");
      assert.equal(gmailCalls(fake.seen), before);
      const status = await m.monitor.monitoringStatusFor(userId);
      assert.equal(status.health.status, "RECONNECT_REQUIRED");
      await assertNoEscalation(m, userId);
    } finally {
      restore();
      fake.server.close();
      await m.prisma.user.delete({ where: { id: userId } }).catch(() => {});
    }
  },
);

test(
  "scheduled maintenance authenticates, renews the watch daily, recovers expired history, and retries Basic Analysis",
  { skip: skipReason },
  async () => {
    const fake = await fakeGmail({
      canary: CANARY,
      headers: PHISHING_HEADERS,
      historyStatus: 404,
      messageIds: ["msg-a", "msg-b"],
    });
    const restore = env(fake.root);
    const m = await load();
    const out = captureEgress();
    // Renewed 25 hours ago: due for its daily renewal; never synced.
    const { userId } = await connectedUser(m, {
      watchRenewedAt: new Date(Date.now() - 25 * 3_600_000),
      lastAutomaticSyncAt: null,
    });
    try {
      const call = (authorization?: string) =>
        m.maintenance.POST(
          new Request("http://127.0.0.1:3000/api/gmail/maintenance", {
            method: "POST",
            headers: authorization ? { authorization } : {},
          }),
        );
      assert.equal((await call()).status, 401);
      assert.equal((await call("Bearer wrong")).status, 401);
      assert.equal(
        (await call("Bearer push-good")).status,
        401,
        "push token is not a scheduler token",
      );
      // Cloud Scheduler OIDC token.
      const response = await call("Bearer scheduler-good");
      assert.equal(response.status, 200);
      const body = await response.json();
      assert.equal(body.renewed, 1);
      assert.equal(body.synced, 1);
      const watch = fake.seen.find((item) =>
        item.path.endsWith("/users/me/watch"),
      );
      assert(watch, "watch renewed");
      const request = JSON.parse(watch.body);
      assert.equal(request.topicName, "projects/mailshield-test/topics/gmail");
      assert.deepEqual(request.labelIds, ["INBOX"]);
      const connection = await m.prisma.gmailConnection.findUnique({
        where: { userId },
      });
      assert(connection.watchRenewedAt.getTime() > Date.now() - 60_000);
      assert.equal(connection.lastErrorCode, "HISTORY_RECOVERED");
      assert.equal(
        connection.historyId,
        "300",
        "recovery saves a new checkpoint",
      );
      const emails = await m.prisma.storedEmail.findMany({
        where: { userId },
        include: { basicAssessments: true },
      });
      assert.equal(emails.length, 2);
      assert(emails.every((item: any) => item.basicAssessments.length === 1));
      // The shared secret also works (for schedulers without OIDC).
      assert.equal((await call(`Bearer ${CRON_SECRET}`)).status, 200);
      assertMetadataOnly(fake.seen);
      assert.deepEqual(out.egress, []);
      await assertNoEscalation(m, userId);
    } finally {
      out.restore();
      restore();
      fake.server.close();
      await m.prisma.user.delete({ where: { id: userId } }).catch(() => {});
    }
  },
);

test(
  "failed Basic Analysis is retried with backoff and capped",
  { skip: skipReason },
  async () => {
    const m = await load();
    const userId = uniqueId("user");
    await m.prisma.user.create({
      data: {
        id: userId,
        email: `${userId}@example.test`,
        threatIntelLookupsEnabled: true,
      },
    });
    try {
      const email = await m.prisma.storedEmail.create({
        data: {
          userId,
          source: "GMAIL",
          sender: "A <a@sender.example>",
          recipients: {},
          selectedHeaders: { returnPath: "<b@sender.example>" },
          rawHeaders: {
            version: 1,
            truncated: false,
            headers: [
              {
                name: "Received",
                value: "from x (x [8.8.8.8]) by mx.google.com",
              },
            ],
          },
          expiresAt: new Date(Date.now() + 86_400_000),
        },
      });
      const ok = async () => ({
        status: "OK",
        source: "test",
        data: { verdict: "CLEAN" },
      });
      const failing = {
        lookupIp: ok,
        lookupDomain: ok,
        verifySpf: () => {
          throw new Error("RESOLVER_DOWN");
        },
      };
      const working = {
        lookupIp: ok,
        lookupDomain: ok,
        verifySpf: async () => "PASS",
      };
      const batch = (backend: unknown) =>
        m.tier.runBasic(() =>
          m.basic.runBasicBatch(userId, undefined, backend),
        );
      assert.deepEqual(await batch(failing), { completed: 0, failed: 1 });
      let row = await m.prisma.storedEmail.findUnique({
        where: { id: email.id },
      });
      assert.equal(row.automaticAnalysisRetries, 1);
      assert(row.automaticAnalysisNextAt > new Date(), "backoff scheduled");
      assert.deepEqual(
        await batch(working),
        { completed: 0, failed: 0 },
        "not before its retry time",
      );
      assert.equal(await m.basic.basicBacklog(userId), 1, "visible as backlog");
      await m.prisma.storedEmail.update({
        where: { id: email.id },
        data: { automaticAnalysisNextAt: new Date(Date.now() - 1000) },
      });
      assert.deepEqual(await batch(working), { completed: 1, failed: 0 });
      row = await m.prisma.storedEmail.findUnique({ where: { id: email.id } });
      assert.equal(row.automaticAnalysisRetries, 0);
      assert.equal(await m.basic.basicBacklog(userId), 0);
      // After the cap, an email is no longer retried automatically.
      const capped = await m.prisma.storedEmail.create({
        data: {
          userId,
          source: "GMAIL",
          recipients: {},
          selectedHeaders: {},
          automaticAnalysisRetries: m.basic.BASIC_MAX_ATTEMPTS,
          expiresAt: new Date(Date.now() + 86_400_000),
        },
      });
      assert.deepEqual(await batch(working), { completed: 0, failed: 0 });
      assert.equal(
        await m.prisma.basicAssessment.count({
          where: { storedEmailId: capped.id },
        }),
        0,
      );
    } finally {
      await m.prisma.user.delete({ where: { id: userId } }).catch(() => {});
    }
  },
);

test(
  "disabling monitoring and disconnecting stop the watch; later pushes are ignored",
  { skip: skipReason },
  async () => {
    const fake = await fakeGmail({ canary: CANARY, headers: PHISHING_HEADERS });
    const restore = env(fake.root);
    const m = await load();
    const { userId, mailbox } = await connectedUser(m);
    try {
      await m.monitor.disableMonitoring(userId);
      assert(fake.seen.some((item) => item.path.endsWith("/users/me/stop")));
      let connection = await m.prisma.gmailConnection.findUnique({
        where: { userId },
      });
      assert.equal(connection.monitoringEnabled, false);
      assert.equal(connection.watchExpiresAt, null);
      const before = gmailCalls(fake.seen);
      const ignored = await m.pubsub.POST(push(mailbox, "150"));
      assert.equal((await ignored.json()).status, "IGNORED");
      // Account disconnection: credentials cleared; pushes still ignored.
      const { disconnectedCredentialState } = await (
        await loadServerModules()
      ).load("lib/data-controls.ts");
      await m.prisma.gmailConnection.update({
        where: { userId },
        data: disconnectedCredentialState(),
      });
      connection = await m.prisma.gmailConnection.findUnique({
        where: { userId },
      });
      assert.equal(connection.accessTokenEncrypted, null);
      assert.equal(connection.refreshTokenEncrypted, null);
      const after = await m.pubsub.POST(push(mailbox, "160"));
      assert.equal((await after.json()).status, "IGNORED");
      assert.equal(gmailCalls(fake.seen), before);
      const status = await m.monitor.monitoringStatusFor(userId);
      assert.equal(status.health.status, "NOT_CONNECTED");
      await assertNoEscalation(m, userId);
    } finally {
      restore();
      fake.server.close();
      await m.prisma.user.delete({ where: { id: userId } }).catch(() => {});
    }
  },
);
