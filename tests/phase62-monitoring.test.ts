import test from "node:test";
import assert from "node:assert/strict";
import {
  MAX_FAST_RETRIES,
  classifyGmailError,
  decodePush,
  monitoringHealth,
  notificationDisposition,
  pushTooOld,
  retryDelayMs,
  watchNeedsRenewal,
} from "../lib/gmail/monitor-core";

const HOUR = 3_600_000;

test("Gmail and OAuth errors are classified without reading their text into logs", () => {
  const cases: [unknown, string | null][] = [
    [{ response: { status: 401 } }, "GMAIL_AUTH"],
    // A revoked or expired refresh token: HTTP 400 invalid_grant.
    [
      { response: { status: 400, data: { error: "invalid_grant" } } },
      "GMAIL_AUTH",
    ],
    [new Error("invalid_grant"), "GMAIL_AUTH"],
    [{ code: 401 }, "GMAIL_AUTH"],
    [{ response: { status: 429 } }, "GMAIL_RATE_LIMIT"],
    [
      {
        response: {
          status: 403,
          data: { error: { errors: [{ reason: "userRateLimitExceeded" }] } },
        },
      },
      "GMAIL_RATE_LIMIT",
    ],
    [{ response: { status: 403 } }, "GMAIL_PERMISSION"],
    [{ response: { status: 404 } }, "GMAIL_NOT_FOUND"],
    [{ response: { status: 503 } }, "GMAIL_UNAVAILABLE"],
    [new Error("SYNC_ALREADY_RUNNING"), null],
    [null, null],
  ];
  for (const [error, code] of cases)
    assert.equal(classifyGmailError(error).code, code, JSON.stringify(error));
  assert.equal(
    classifyGmailError({
      response: { status: 429, headers: { "retry-after": "120" } },
    }).retryAfterMs,
    120_000,
  );
  assert.equal(
    classifyGmailError({
      response: {
        status: 429,
        headers: new Headers({ "retry-after": "30" }),
      },
    }).retryAfterMs,
    30_000,
  );
  const now = Date.parse("2026-12-01T00:00:00Z");
  assert.equal(
    classifyGmailError(
      {
        response: {
          status: 429,
          headers: { "retry-after": "Tue, 01 Dec 2026 00:05:00 GMT" },
        },
      },
      now,
    ).retryAfterMs,
    300_000,
  );
});

test("retries back off exponentially, never stop for good, and respect Retry-After", () => {
  assert.equal(retryDelayMs(0, null), 2 * 60_000);
  assert.equal(retryDelayMs(1, null), 4 * 60_000);
  assert.equal(retryDelayMs(4, null), 32 * 60_000);
  assert.equal(retryDelayMs(MAX_FAST_RETRIES, null), 6 * HOUR);
  assert.equal(retryDelayMs(50, null), 6 * HOUR, "still retried");
  assert.equal(retryDelayMs(0, 10 * 60_000), 10 * 60_000);
  assert.equal(retryDelayMs(3, 1_000), 16 * 60_000);
});

test("the watch is renewed daily, before expiry, and when missing", () => {
  const now = new Date("2026-12-01T12:00:00Z");
  const days = (n: number) => new Date(now.getTime() + n * 24 * HOUR);
  assert.equal(watchNeedsRenewal(null, now), true);
  assert.equal(watchNeedsRenewal(days(1), now, days(-0.1)), true, "within 48h");
  assert.equal(watchNeedsRenewal(days(6), now, days(-0.5)), false);
  assert.equal(watchNeedsRenewal(days(6), now, days(-1.1)), true, "daily");
  assert.equal(watchNeedsRenewal(days(6), now), false, "legacy callers");
});

test("monitoring health explains every state, including failures", () => {
  const now = new Date("2026-12-01T12:00:00Z");
  const base = {
    status: "CONNECTED",
    monitoringEnabled: true,
    watchExpiresAt: new Date(now.getTime() + 5 * 24 * HOUR) as Date | null,
    watchRenewedAt: new Date(now.getTime() - HOUR),
    lastNotificationAt: new Date(now.getTime() - 10 * 60_000),
    lastAutomaticSyncAt: new Date(now.getTime() - 10 * 60_000),
    retryCount: 0,
    retryAfter: null as Date | null,
    monitoringError: null as string | null,
  };
  const opts = { pubsubConfigured: true, recoveryMinutes: 15, now };
  const status = (overrides: Partial<typeof base>, extra = {}) =>
    monitoringHealth({ ...base, ...overrides }, { ...opts, ...extra }).status;
  assert.equal(status({}), "ACTIVE");
  assert.equal(monitoringHealth(null, opts).status, "NOT_CONNECTED");
  assert.equal(status({ status: "RECONNECT_REQUIRED" }), "RECONNECT_REQUIRED");
  assert.equal(status({ monitoringEnabled: false }), "DISABLED");
  assert.equal(status({}, { pubsubConfigured: false }), "NOT_CONFIGURED");
  assert.equal(
    status({
      retryCount: 1,
      retryAfter: new Date(now.getTime() + 60_000),
      monitoringError: "GMAIL_RATE_LIMIT",
    }),
    "BACKING_OFF",
  );
  assert.equal(status({ retryCount: MAX_FAST_RETRIES }), "SUSPENDED");
  assert.equal(status({ watchExpiresAt: null }), "RENEWAL_DUE");
  assert.equal(
    status({ watchRenewedAt: new Date(now.getTime() - 30 * HOUR) }),
    "RENEWAL_DUE",
  );
  assert.equal(
    status({
      lastNotificationAt: new Date(now.getTime() - 12 * HOUR),
      lastAutomaticSyncAt: new Date(now.getTime() - 12 * HOUR),
    }),
    "DEGRADED",
  );
  assert.equal(status({}, { backlog: 3 }), "DEGRADED");
  assert.match(
    monitoringHealth(
      {
        ...base,
        retryCount: 1,
        retryAfter: new Date(now.getTime() + 60_000),
        monitoringError: "GMAIL_RATE_LIMIT",
      },
      opts,
    ).message,
    /GMAIL_RATE_LIMIT/,
  );
});

test("push payloads are strictly validated; replays and old pushes are recognized", () => {
  const sub = "projects/p/subscriptions/s";
  const data = Buffer.from(
    JSON.stringify({ emailAddress: "User@Example.com", historyId: "123" }),
  ).toString("base64");
  const ok = decodePush(
    {
      subscription: sub,
      message: { messageId: "m1", data, publishTime: "2026-12-01T00:00:00Z" },
    },
    sub,
  );
  assert.deepEqual(ok, {
    pubsubId: "m1",
    mailbox: "user@example.com",
    historyId: "123",
    publishTime: "2026-12-01T00:00:00Z",
  });
  for (const bad of [
    null,
    {
      subscription: "projects/p/subscriptions/other",
      message: { messageId: "m1", data },
    },
    { subscription: sub, message: { messageId: "bad id!", data } },
    { subscription: sub, message: { messageId: "m1", data: "%%%" } },
    {
      subscription: sub,
      message: {
        messageId: "m1",
        data: Buffer.from(
          JSON.stringify({ emailAddress: "x", historyId: "1" }),
        ).toString("base64"),
      },
    },
    {
      subscription: sub,
      message: {
        messageId: "m1",
        data: Buffer.from(
          JSON.stringify({ emailAddress: "a@b.co", historyId: "0" }),
        ).toString("base64"),
      },
    },
  ])
    assert.throws(() => decodePush(bad, sub), /INVALID_PUSH/);
  const now = Date.parse("2026-12-10T00:00:00Z");
  assert.equal(pushTooOld("2026-12-01T00:00:00Z", now), true);
  assert.equal(pushTooOld("2026-12-09T00:00:00Z", now), false);
  assert.equal(pushTooOld(undefined, now), false);
  assert.equal(
    notificationDisposition("COMPLETED", 1, "9", "5", false),
    "DUPLICATE",
  );
  assert.equal(notificationDisposition("RECEIVED", 0, "4", "5", false), "OLD");
  assert.equal(notificationDisposition("RECEIVED", 0, "4", "5", true), "SYNC");
  assert.equal(
    notificationDisposition("FAILED", 5, "9", "5", false),
    "RETRY_EXHAUSTED",
  );
});

test("a token for another audience is rejected even if the verifier accepted it", async () => {
  const { verifyGoogleOidc } = await import("../lib/gmail/push-auth");
  const verify = (aud: string) =>
    (async () => ({
      getPayload: () => ({
        aud,
        exp: Math.floor(Date.now() / 1000) + 3600,
        email: "push@demo.iam.gserviceaccount.com",
        email_verified: true,
        iss: "https://accounts.google.com",
      }),
    })) as never;
  const audience = "https://demo.example/api/gmail/pubsub";
  await assert.doesNotReject(
    verifyGoogleOidc(
      "Bearer t",
      audience,
      "push@demo.iam.gserviceaccount.com",
      verify(audience),
    ),
  );
  await assert.rejects(
    verifyGoogleOidc(
      "Bearer t",
      audience,
      "push@demo.iam.gserviceaccount.com",
      verify("https://demo.example/api/gmail/maintenance"),
    ),
    /UNAUTHORIZED_PUSH/,
  );
});

test("the history checkpoint only moves forward", async () => {
  const { laterHistoryId } = await import("../lib/gmail/sync-core");
  assert.equal(laterHistoryId("200", "500"), "500");
  assert.equal(laterHistoryId("900", "500"), "900");
  assert.equal(laterHistoryId(null, "500"), "500");
  assert.equal(
    laterHistoryId("12345678901234567890", "9"),
    "12345678901234567890",
  );
});

test("tokens past their expiry or issued in the future are rejected", async () => {
  const { verifyGoogleOidc } = await import("../lib/gmail/push-auth");
  const audience = "https://demo.example/api/gmail/pubsub";
  const account = "push@demo.iam.gserviceaccount.com";
  const now = Math.floor(Date.now() / 1000);
  const verify = (claims: Record<string, unknown>) =>
    (async () => ({
      getPayload: () => ({
        aud: audience,
        email: account,
        email_verified: true,
        iss: "https://accounts.google.com",
        exp: now + 3600,
        iat: now,
        ...claims,
      }),
    })) as never;
  await assert.doesNotReject(
    verifyGoogleOidc("Bearer t", audience, account, verify({})),
  );
  for (const claims of [
    { exp: now - 1 },
    { exp: undefined },
    { iat: now + 3600 },
  ])
    await assert.rejects(
      verifyGoogleOidc("Bearer t", audience, account, verify(claims)),
      /UNAUTHORIZED_PUSH/,
    );
});
