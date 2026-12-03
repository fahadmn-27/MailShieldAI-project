import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { loadServerModules, skipReason, uniqueId } from "./helpers";

/*
 * Phase 6.5 regression tests from the Gmail Add-on proof of concept
 * (Apps Script, test account, synthetic emails E1-E4, 1-3 December 2026).
 * Gmail's responses are reproduced exactly as observed:
 * - P9:      403 "Expired access token" (at 6, 11, 30 and 1,076 minutes)
 * - P-OTHER: 403 "Access token does not grant access to the requested message"
 *            and 403 insufficientPermissions for listing
 * - P8:      403 PERMISSION_DENIED "No valid gmail addon scope provided."
 * - E2:      original message 1,442,841 bytes, read in full after the click
 * - E3:      20 MB attachment; the PoC timed out (45 s) downloading it several times
 */

const EML = readFileSync(
  new URL("../fixtures/phase3-upload.eml", import.meta.url),
);
const gmailError = (
  code: number,
  message: string,
  reason: string,
  status?: string,
) => ({
  error: {
    code,
    message,
    errors: [{ message, domain: "global", reason }],
    ...(status ? { status } : {}),
  },
});
const P9_EXPIRED = gmailError(403, "Expired access token", "forbidden");
const P_OTHER = gmailError(
  403,
  "Access token does not grant access to the requested message: msg-f:1883378996904733435",
  "forbidden",
);
const P_OTHER_LIST = gmailError(
  403,
  "Request had insufficient authentication scopes.",
  "insufficientPermissions",
);
const P8_ON_OPEN = gmailError(
  403,
  "No valid gmail addon scope provided.",
  "forbidden",
  "PERMISSION_DENIED",
);
const E2_SIZE = 1_442_841;
const E3_SIZE = 27_600_000; // 20 MB attachment, base64-encoded in the original
const FULL = {
  id: "m",
  payload: {
    mimeType: "text/plain",
    headers: [
      { name: "From", value: "Billing <billing@example.test>" },
      { name: "Subject", value: "POC E3 large" },
      { name: "Date", value: "Tue, 01 Dec 2026 13:11:00 +0000" },
    ],
    body: {
      data: Buffer.from(
        "Synthetic test message three, large attachment.",
      ).toString("base64url"),
    },
  },
};

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });

/** Gmail stub keyed by format; records every request. */
function stubGmail(routes: Record<string, () => Response | Promise<Response>>) {
  const calls: string[] = [];
  const original = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input instanceof Request ? input.url : input));
    if (url.host !== "gmail.googleapis.com")
      throw new Error(`blocked in test: ${url.host}`);
    const format = url.searchParams.get("format") ?? "";
    calls.push(format);
    const route = routes[format];
    if (!route) throw new Error(`unexpected Gmail request: ${format}`);
    if (init?.signal?.aborted) throw init.signal.reason;
    return Promise.race([
      route(),
      new Promise<Response>((_, reject) =>
        init?.signal?.addEventListener("abort", () =>
          reject(init.signal!.reason),
        ),
      ),
    ]);
  }) as typeof fetch;
  return { calls, restore: () => (globalThis.fetch = original) };
}

const event = (messageId = "msgE") => ({
  authorizationEventObject: { userOAuthToken: "ya29.test-user-token" },
  gmail: { messageId, accessToken: "test-message-token" },
});

test("Gmail error classification matches the responses observed in the PoC", async () => {
  const { load } = await loadServerModules();
  const { classifyGmailError } = await load("lib/addon/ingest.ts");
  assert.equal(classifyGmailError(403, P9_EXPIRED), "ADDON_TOKEN_EXPIRED");
  assert.equal(classifyGmailError(403, P_OTHER), "ADDON_MESSAGE_FORBIDDEN");
  assert.equal(classifyGmailError(403, P_OTHER_LIST), "ADDON_SCOPE_MISSING");
  assert.equal(classifyGmailError(403, P8_ON_OPEN), "ADDON_SCOPE_MISSING");
  assert.equal(
    classifyGmailError(403, gmailError(403, "Something else", "forbidden")),
    "ADDON_PERMISSION_DENIED",
  );
  assert.equal(classifyGmailError(403, null), "ADDON_PERMISSION_DENIED");
  assert.equal(classifyGmailError(401, {}), "ADDON_TOKEN_REJECTED");
  assert.equal(classifyGmailError(404, {}), "ADDON_MESSAGE_NOT_FOUND");
  assert.equal(classifyGmailError(429, {}), "ADDON_GMAIL_UNAVAILABLE");
  assert.equal(classifyGmailError(503, {}), "ADDON_GMAIL_UNAVAILABLE");
});

test("the size limit is a configurable engineering limit, capped by the parser", async () => {
  const { load } = await loadServerModules();
  const { rawMaxBytes } = await load("lib/addon/ingest.ts");
  const MB = 1024 * 1024;
  assert.equal(rawMaxBytes({}), 5 * MB);
  assert.equal(rawMaxBytes({ ADDON_RAW_MAX_BYTES: String(2 * MB) }), 2 * MB);
  assert.equal(rawMaxBytes({ ADDON_RAW_MAX_BYTES: String(50 * MB) }), 5 * MB);
  for (const bad of ["", "abc", "-1", "0", "1.5"])
    assert.equal(rawMaxBytes({ ADDON_RAW_MAX_BYTES: bad }), 5 * MB, bad);
});

test("fetch: E2-sized original is read once; E3-sized email never downloads the original", async () => {
  const { load } = await loadServerModules();
  const { fetchOpenedMessage } = await load("lib/addon/ingest.ts");
  let stub = stubGmail({
    metadata: () => json({ id: "e2", sizeEstimate: E2_SIZE }),
    raw: () => json({ id: "e2", raw: EML.toString("base64url") }),
  });
  try {
    const e2 = await fetchOpenedMessage(event());
    assert.equal(e2.mode, "RAW");
    assert.deepEqual(stub.calls, ["metadata", "raw"]);
  } finally {
    stub.restore();
  }
  stub = stubGmail({
    metadata: () => json({ id: "e3", sizeEstimate: E3_SIZE }),
    full: () => json(FULL),
  });
  try {
    const e3 = await fetchOpenedMessage(event());
    assert.equal(e3.mode, "PARSED");
    assert.equal(e3.reason, "RAW_OVER_LIMIT");
    assert.deepEqual(stub.calls, ["metadata", "full"], "no original download");
  } finally {
    stub.restore();
  }
  // A lower configured limit sends E2 to reduced mode too.
  stub = stubGmail({
    metadata: () => json({ id: "e2", sizeEstimate: E2_SIZE }),
    full: () => json(FULL),
  });
  try {
    const limited = await fetchOpenedMessage(event(), {
      maxBytes: 1024 * 1024,
    });
    assert.equal(limited.mode, "PARSED");
    assert.deepEqual(stub.calls, ["metadata", "full"]);
  } finally {
    stub.restore();
  }
  // The size estimate understated the original: still reduced, never stored raw.
  stub = stubGmail({
    metadata: () => json({ id: "x", sizeEstimate: 10 }),
    raw: () => json({ id: "x", raw: Buffer.alloc(2048).toString("base64url") }),
    full: () => json(FULL),
  });
  try {
    const under = await fetchOpenedMessage(event(), { maxBytes: 1024 });
    assert.equal(under.mode, "PARSED");
    assert.equal(under.reason, "RAW_OVER_LIMIT");
  } finally {
    stub.restore();
  }
});

test("fetch: expired, other-message, and scope errors stop at once; other 403s fall back", async () => {
  const { load } = await loadServerModules();
  const { fetchOpenedMessage } = await load("lib/addon/ingest.ts");
  const cases: [string, Record<string, () => Response>, RegExp, string[]][] = [
    [
      "P9 on metadata",
      { metadata: () => json(P9_EXPIRED, 403) },
      /ADDON_TOKEN_EXPIRED/,
      ["metadata"],
    ],
    [
      "P9 on raw",
      {
        metadata: () => json({ sizeEstimate: E2_SIZE }),
        raw: () => json(P9_EXPIRED, 403),
      },
      /ADDON_TOKEN_EXPIRED/,
      ["metadata", "raw"],
    ],
    [
      "P-OTHER",
      { metadata: () => json(P_OTHER, 403) },
      /ADDON_MESSAGE_FORBIDDEN/,
      ["metadata"],
    ],
    [
      "P8",
      { metadata: () => json(P8_ON_OPEN, 403) },
      /ADDON_SCOPE_MISSING/,
      ["metadata"],
    ],
    [
      "401",
      { metadata: () => json({}, 401) },
      /ADDON_TOKEN_REJECTED/,
      ["metadata"],
    ],
    [
      "404",
      { metadata: () => json({}, 404) },
      /ADDON_MESSAGE_NOT_FOUND/,
      ["metadata"],
    ],
    [
      "503",
      { metadata: () => json({}, 503) },
      /ADDON_GMAIL_UNAVAILABLE/,
      ["metadata"],
    ],
  ];
  for (const [name, routes, error, calls] of cases) {
    const stub = stubGmail(routes);
    try {
      await assert.rejects(() => fetchOpenedMessage(event()), error, name);
      assert.deepEqual(stub.calls, calls, name);
    } finally {
      stub.restore();
    }
  }
  // A generic refusal of the original only: reduced mode, disclosed.
  const stub = stubGmail({
    metadata: () => json({ sizeEstimate: E2_SIZE }),
    raw: () =>
      json(gmailError(403, "Raw format not allowed", "forbidden"), 403),
    full: () => json(FULL),
  });
  try {
    const result = await fetchOpenedMessage(event());
    assert.equal(result.mode, "PARSED");
    assert.equal(result.reason, "RAW_UNAVAILABLE_403");
  } finally {
    stub.restore();
  }
});

test("fetch: a slow Gmail response ends within the time budget", async () => {
  const { load } = await loadServerModules();
  const { fetchOpenedMessage } = await load("lib/addon/ingest.ts");
  const stub = stubGmail({
    // Answers only after 4 s (a held timer; abort timers do not keep Node alive).
    metadata: () =>
      new Promise<Response>((resolve) =>
        setTimeout(() => resolve(json({ sizeEstimate: 1 })), 4_000),
      ),
  });
  try {
    const started = Date.now();
    await assert.rejects(
      () => fetchOpenedMessage(event(), { deadline: Date.now() + 1_500 }),
      /ADDON_GMAIL_TIMEOUT/,
    );
    assert.ok(Date.now() - started < 3_000);
    await assert.rejects(
      () => fetchOpenedMessage(event(), { deadline: Date.now() + 500 }),
      /ADDON_GMAIL_TIMEOUT/,
    );
    assert.equal(stub.calls.length, 1, "no request once the budget is spent");
  } finally {
    stub.restore();
  }
});

// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function linkedUser(prisma: any, link: any) {
  const sub = uniqueId("sub");
  const userId = uniqueId("addonpoc");
  await prisma.user.create({
    data: {
      id: userId,
      email: `${userId}@example.test`,
      accounts: {
        create: { type: "oidc", provider: "google", providerAccountId: sub },
      },
    },
  });
  await link.linkAddon(userId, link.createLinkNonce(sub, null));
  return { userId, user: { sub, email: null } };
}

test(
  "start: expired token stores nothing; scope error asks Google; E3 runs reduced and says so",
  { skip: skipReason },
  async () => {
    process.env.PLAYBOOK_ENABLED = "true";
    process.env.APP_URL ||= "http://localhost:3000";
    const { load } = await loadServerModules();
    const { prisma } = await load("lib/db.ts");
    const link = await load("lib/addon/link.ts");
    const service = await load("lib/addon/service.ts");
    const { userId, user } = await linkedUser(prisma, link);
    let stub = stubGmail({ metadata: () => json(P9_EXPIRED, 403) });
    try {
      await assert.rejects(
        () => service.handleStart(event("expiredMsg"), user, () => undefined),
        /ADDON_TOKEN_EXPIRED/,
      );
      assert.equal(
        await prisma.storedEmail.count({ where: { userId } }),
        0,
        "nothing stored",
      );
      stub.restore();
      stub = stubGmail({ metadata: () => json(P8_ON_OPEN, 403) });
      const ask = await service.handleStart(
        event("scopeMsg"),
        user,
        () => undefined,
      );
      assert.deepEqual(Object.keys(ask), ["requesting_google_scopes"]);
      stub.restore();

      stub = stubGmail({
        metadata: () => json({ id: "e3", sizeEstimate: E3_SIZE }),
        full: () => json(FULL),
      });
      const work: Array<() => Promise<unknown>> = [];
      const card = JSON.stringify(
        await service.handleStart(
          event("e3Msg"),
          user,
          (w: () => Promise<unknown>) => work.push(w),
        ),
      );
      assert.deepEqual(stub.calls, ["metadata", "full"]);
      assert.match(card, /REDUCED Deep Check/);
      assert.match(card, /independent SPF, DKIM and DMARC verification/);
      assert.match(card, /attachment contents and hashes/);
      const email = await prisma.storedEmail.findFirstOrThrow({
        where: { userId, gmailMessageId: "e3Msg" },
        include: { rawMessage: true },
      });
      assert.equal(email.rawMessage, null);
      assert.match(
        email.parseNote ?? "",
        /larger than MailShield's 5 MB limit/,
      );
      await work[0]();
      const status = JSON.stringify(
        await service.handleStatus(event("e3Msg"), user),
      );
      assert.match(status, /This was a REDUCED Deep Check/);
    } finally {
      stub.restore();
      await prisma.user.deleteMany({ where: { id: userId } });
    }
  },
);

test("identity: no user ID token means the email-address scope is missing", async () => {
  const { load } = await loadServerModules();
  const verify = await load("lib/addon/verify.ts");
  assert.equal(
    verify.identityScopeMissing({ authorizationEventObject: {} }),
    true,
  );
  assert.equal(verify.identityScopeMissing({}), true);
  assert.equal(
    verify.identityScopeMissing({
      authorizationEventObject: { userIdToken: "x" },
    }),
    false,
  );
  assert.ok(verify.ADDON_REQUIRED_SCOPES.includes(verify.USERINFO_EMAIL_SCOPE));
});
