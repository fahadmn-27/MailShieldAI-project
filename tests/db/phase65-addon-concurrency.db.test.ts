import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { loadServerModules, skipReason, uniqueId } from "./helpers";

/*
 * Phase 6.5: simultaneous "Send and analyze" clicks on the same Gmail message
 * must produce one stored email, one Deep Check authorization and one
 * investigation, and no click may show an error card. Also: per-user lock
 * isolation, transaction rollback, and retry after a failed or stopped start.
 * Run against a direct connection and through PgBouncer in transaction
 * pooling mode (the pooling model of Neon's pooled connection string).
 */

const EML = readFileSync(
  new URL("../fixtures/phase3-upload.eml", import.meta.url),
);
const FULL = {
  id: "m",
  payload: {
    mimeType: "text/plain",
    headers: [
      { name: "From", value: "Billing <billing@example.test>" },
      { name: "Subject", value: "Concurrency reduced" },
      { name: "Date", value: "Tue, 01 Dec 2026 13:11:00 +0000" },
    ],
    body: {
      data: Buffer.from("Synthetic concurrency message.").toString("base64url"),
    },
  },
};
const json = (body: unknown) =>
  new Response(JSON.stringify(body), {
    status: 200,
    headers: { "content-type": "application/json" },
  });

type Mode = "RAW" | "PARSED";
type Job = () => Promise<unknown>;

/** Gmail stub; responses are delayed so that all clicks pass the first check. */
function stubGmail(mode: Mode) {
  const routes: Record<string, () => Response> =
    mode === "RAW"
      ? {
          metadata: () => json({ id: "r", sizeEstimate: EML.length }),
          raw: () => json({ id: "r", raw: EML.toString("base64url") }),
        }
      : {
          metadata: () => json({ id: "p", sizeEstimate: 30_000_000 }),
          full: () => json(FULL),
        };
  const original = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = new URL(String(input instanceof Request ? input.url : input));
    if (url.host !== "gmail.googleapis.com")
      throw new Error(`blocked in test: ${url.host}`);
    const route = routes[url.searchParams.get("format") ?? ""];
    if (!route) throw new Error("unexpected Gmail request");
    calls += 1;
    await new Promise((resolve) => setTimeout(resolve, 150));
    return route();
  }) as typeof fetch;
  return {
    calls: () => calls,
    restore: () => (globalThis.fetch = original),
  };
}

const event = (messageId: string) => ({
  authorizationEventObject: { userOAuthToken: "ya29.test-user-token" },
  gmail: { messageId, accessToken: "test-message-token" },
});

async function setup() {
  process.env.PLAYBOOK_ENABLED = "true";
  process.env.APP_URL ||= "http://localhost:3000";
  const { load } = await loadServerModules();
  const { prisma } = await load("lib/db.ts");
  const link = await load("lib/addon/link.ts");
  const service = await load("lib/addon/service.ts");
  return { prisma, link, service };
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function linkedUser(prisma: any, link: any) {
  const sub = uniqueId("sub");
  const userId = uniqueId("addonrace");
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

/** Sends n simultaneous clicks; returns the cards, errors and timings. */
async function clicks(
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  service: any,
  user: unknown,
  messageId: string,
  n: number,
  work: Job[],
) {
  const timings: number[] = [];
  const results = await Promise.allSettled(
    Array.from({ length: n }, async () => {
      const started = performance.now();
      try {
        return await service.handleStart(event(messageId), user, (job: Job) =>
          work.push(job),
        );
      } finally {
        timings.push(performance.now() - started);
      }
    }),
  );
  return {
    cards: results
      .filter((r) => r.status === "fulfilled")
      .map((r) => JSON.stringify((r as PromiseFulfilledResult<unknown>).value)),
    errors: results
      .filter((r) => r.status === "rejected")
      .map((r) => String((r as PromiseRejectedResult).reason)),
    maxMs: Math.round(Math.max(...timings)),
  };
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function counts(prisma: any, userId: string) {
  const [emails, authorizations, live, runs, contents, raws] =
    await Promise.all([
      prisma.storedEmail.count({ where: { userId } }),
      prisma.deepCheckAuthorization.count({ where: { userId } }),
      prisma.deepCheckAuthorization.count({
        where: { userId, revokedAt: null },
      }),
      prisma.playbookRun.count({ where: { userId } }),
      prisma.emailContent.count({ where: { userId } }),
      prisma.rawMessage.count({ where: { userId } }),
    ]);
  return { emails, authorizations, live, runs, contents, raws };
}

const started = (cards: string[]) =>
  cards.filter((c) => c.includes("Deep Check started")).length;

for (const mode of ["RAW", "PARSED"] as const)
  for (const n of [2, 10])
    test(
      `${n} simultaneous clicks (${mode}): one email, one authorization, one investigation`,
      { skip: skipReason },
      async () => {
        const { prisma, link, service } = await setup();
        const { userId, user } = await linkedUser(prisma, link);
        const gmail = stubGmail(mode);
        const work: Job[] = [];
        try {
          const result = await clicks(service, user, uniqueId("race"), n, work);
          await Promise.all(work.map((job) => job()));
          assert.deepEqual(result.errors, [], "no click fails");
          assert.equal(started(result.cards), 1, "one click starts");
          assert.equal(
            result.cards.filter((c) => c.includes("MailShield Deep Check"))
              .length,
            n - 1,
            "the other clicks get the status card",
          );
          const c = await counts(prisma, userId);
          assert.equal(c.emails, 1, "one stored email");
          assert.equal(c.authorizations, 1, "one authorization");
          assert.equal(c.runs, 1, "one investigation");
          assert.equal(c.contents, 1, "one encrypted content record");
          assert.equal(c.raws, mode === "RAW" ? 1 : 0);
          console.log(
            `# ${mode} x${n}: slowest click ${result.maxMs} ms (incl. 150-300 ms stubbed Gmail), Gmail requests ${gmail.calls()}`,
          );
        } finally {
          gmail.restore();
        }
      },
    );

test(
  "the lock is per user: two users, same Gmail message id, at the same time",
  { skip: skipReason },
  async () => {
    const { prisma, link, service } = await setup();
    const a = await linkedUser(prisma, link);
    const b = await linkedUser(prisma, link);
    const gmail = stubGmail("RAW");
    const work: Job[] = [];
    const messageId = uniqueId("shared");
    try {
      const [ra, rb] = await Promise.all([
        clicks(service, a.user, messageId, 3, work),
        clicks(service, b.user, messageId, 3, work),
      ]);
      await Promise.all(work.map((job) => job()));
      assert.deepEqual([...ra.errors, ...rb.errors], []);
      assert.equal(started(ra.cards), 1);
      assert.equal(started(rb.cards), 1);
      for (const { userId } of [a, b]) {
        const c = await counts(prisma, userId);
        assert.deepEqual(
          [c.emails, c.authorizations, c.runs],
          [1, 1, 1],
          "each user has their own email, authorization and run",
        );
      }
    } finally {
      gmail.restore();
    }
  },
);

test(
  "a failure inside the transaction rolls back everything; a retry then works",
  { skip: skipReason },
  async () => {
    const { prisma, link, service } = await setup();
    const { userId, user } = await linkedUser(prisma, link);
    // Test-only trigger: creating this user's authorization fails, after the
    // email, its raw message and its content were written in the transaction.
    await prisma.$executeRawUnsafe(`
      CREATE OR REPLACE FUNCTION addon_test_fail() RETURNS trigger AS $$
      BEGIN
        IF NEW."userId" = '${userId}' THEN RAISE EXCEPTION 'ADDON_TEST_FAIL'; END IF;
        RETURN NEW;
      END $$ LANGUAGE plpgsql`);
    await prisma.$executeRawUnsafe(
      `CREATE TRIGGER addon_test_fail BEFORE INSERT ON "DeepCheckAuthorization" FOR EACH ROW EXECUTE FUNCTION addon_test_fail()`,
    );
    const gmail = stubGmail("RAW");
    const work: Job[] = [];
    const messageId = uniqueId("rollback");
    try {
      const failed = await clicks(service, user, messageId, 1, work);
      assert.equal(failed.errors.length, 1);
      assert.match(failed.errors[0], /ADDON_TEST_FAIL/);
      const c = await counts(prisma, userId);
      assert.deepEqual(
        [c.emails, c.raws, c.contents, c.authorizations],
        [0, 0, 0, 0],
        "nothing remains after the rollback",
      );
      assert.equal(work.length, 0, "no investigation was scheduled");
    } finally {
      await prisma.$executeRawUnsafe(
        `DROP TRIGGER IF EXISTS addon_test_fail ON "DeepCheckAuthorization"`,
      );
      await prisma.$executeRawUnsafe(
        `DROP FUNCTION IF EXISTS addon_test_fail()`,
      );
    }
    try {
      const retry = await clicks(service, user, messageId, 1, work);
      await Promise.all(work.map((job) => job()));
      assert.deepEqual(retry.errors, []);
      assert.equal(started(retry.cards), 1);
      const c = await counts(prisma, userId);
      assert.deepEqual([c.emails, c.authorizations, c.runs], [1, 1, 1]);
    } finally {
      gmail.restore();
    }
  },
);

test(
  "a start that fails before its investigation exists does not block a retry",
  { skip: skipReason },
  async () => {
    const { prisma, link, service } = await setup();
    const { userId, user } = await linkedUser(prisma, link);
    const gmail = stubGmail("PARSED");
    const messageId = uniqueId("failstart");
    try {
      const first: Job[] = [];
      assert.equal(
        started((await clicks(service, user, messageId, 1, first)).cards),
        1,
      );
      // The investigation cannot start: the stored email expired in between.
      const email = await prisma.storedEmail.findFirstOrThrow({
        where: { userId },
      });
      await prisma.storedEmail.update({
        where: { id: email.id },
        data: { expiresAt: new Date(Date.now() - 1000) },
      });
      await Promise.all(first.map((job) => job()));
      let c = await counts(prisma, userId);
      assert.deepEqual(
        [c.authorizations, c.live, c.runs],
        [1, 0, 0],
        "the failed start released its authorization",
      );
      await prisma.storedEmail.update({
        where: { id: email.id },
        data: { expiresAt: email.expiresAt },
      });
      const second: Job[] = [];
      const retry = await clicks(service, user, messageId, 1, second);
      await Promise.all(second.map((job) => job()));
      assert.equal(started(retry.cards), 1, "the retry starts again");
      c = await counts(prisma, userId);
      assert.deepEqual(
        [c.emails, c.authorizations, c.live, c.runs],
        [1, 2, 1, 1],
      );
      assert.equal(gmail.calls(), 2, "the retry reused the stored email");
    } finally {
      gmail.restore();
    }
  },
);

test(
  "a start that was stopped (no investigation) can be retried after the grace period",
  { skip: skipReason },
  async () => {
    const { prisma, link, service } = await setup();
    const { userId, user } = await linkedUser(prisma, link);
    const gmail = stubGmail("RAW");
    const messageId = uniqueId("stopped");
    try {
      // The background work never runs (the function was stopped).
      assert.equal(
        started((await clicks(service, user, messageId, 1, [])).cards),
        1,
      );
      const soon = await clicks(service, user, messageId, 1, []);
      assert.equal(started(soon.cards), 0, "within the grace period: status");
      assert.match(
        soon.cards[0],
        /Send and analyze/,
        "the card offers a retry",
      );
      assert.equal((await counts(prisma, userId)).authorizations, 1);
      await prisma.deepCheckAuthorization.updateMany({
        where: { userId },
        data: {
          createdAt: new Date(Date.now() - service.START_GRACE_MS - 1000),
        },
      });
      const work: Job[] = [];
      const later = await clicks(service, user, messageId, 1, work);
      await Promise.all(work.map((job) => job()));
      assert.equal(started(later.cards), 1, "after the grace period: restart");
      const c = await counts(prisma, userId);
      assert.deepEqual(
        [c.emails, c.authorizations, c.live, c.runs],
        [1, 2, 1, 1],
        "the stopped authorization was revoked; one investigation",
      );
    } finally {
      gmail.restore();
    }
  },
);
