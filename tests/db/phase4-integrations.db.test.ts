import test from "node:test";
import assert from "node:assert/strict";
import { loadServerModules, skipReason, uniqueId } from "./helpers";

/* eslint-disable @typescript-eslint/no-explicit-any */
let cached: any = null;
async function modules() {
  if (cached) return cached;
  const { load } = await loadServerModules();
  cached = {
    prisma: (await load("lib/db.ts")).prisma,
    infra: await load("lib/playbook/integrations/infra-db.ts"),
    orchestrator: await load("lib/playbook/orchestrator.ts"),
    storeEmlUpload: (await load("lib/eml.ts")).storeEmlUpload,
    cleanup: (await load("lib/cleanup.ts")).cleanupExpiredEmails,
  };
  return cached;
}
test.after(async () => {
  if (cached) await cached.prisma.$disconnect();
});

test(
  "the shared rate limiter never exceeds a limit under concurrency, and cooldowns block calls",
  { skip: skipReason },
  async () => {
    const m = await modules();
    const service = uniqueId("svc");
    const now = new Date();
    const decisions = await Promise.all(
      Array.from({ length: 10 }, () =>
        m.infra.dbRateLimiter.acquire(
          service,
          { perMinute: 4, perDay: 100 },
          now,
        ),
      ),
    );
    assert.equal(decisions.filter((item: any) => item.allowed).length, 4);
    const day = await m.prisma.externalRateLimit.findFirst({
      where: { service, window: "day" },
    });
    assert.equal(
      day.count,
      4,
      "refused requests did not consume the daily quota",
    );
    const next = new Date(now.getTime() + 61_000);
    assert.equal(
      (
        await m.infra.dbRateLimiter.acquire(
          service,
          { perMinute: 4, perDay: 100 },
          next,
        )
      ).allowed,
      true,
      "a new minute window opens",
    );
    await m.infra.dbRateLimiter.coolDown(service, Date.now() + 60_000);
    assert.equal(
      (
        await m.infra.dbRateLimiter.acquire(
          service,
          { perMinute: 4 },
          new Date(),
        )
      ).allowed,
      false,
    );
    await m.prisma.externalRateLimit.deleteMany({ where: { service } });
    await m.prisma.externalServiceState.deleteMany({ where: { service } });
  },
);

test(
  "the lookup cache expires entries and cleanup removes them",
  { skip: skipReason },
  async () => {
    const m = await modules();
    const service = uniqueId("svc");
    await m.infra.dbCache.set(
      service,
      "k1",
      { status: "OK", data: { verdict: "CLEAN" } },
      60_000,
    );
    assert.deepEqual(await m.infra.dbCache.get(service, "k1"), {
      status: "OK",
      data: { verdict: "CLEAN" },
    });
    await m.infra.dbCache.set(service, "k2", { status: "OK" }, -1);
    assert.equal(await m.infra.dbCache.get(service, "k2"), null);
    await m.cleanup();
    assert.equal(
      await m.prisma.externalLookupCache.count({
        where: { service, keyHash: "k2" },
      }),
      0,
    );
    assert.equal(
      await m.prisma.externalLookupCache.count({
        where: { service, keyHash: "k1" },
      }),
      1,
    );
    await m.prisma.externalLookupCache.deleteMany({ where: { service } });
  },
);

test(
  "each run records a consent snapshot: lookups follow the user's setting, submission and upload default off",
  { skip: skipReason },
  async () => {
    const m = await modules();
    const userId = uniqueId("user");
    await m.prisma.user.create({
      data: {
        id: userId,
        email: `${userId}@example.test`,
        threatIntelLookupsEnabled: true,
      },
    });
    try {
      const eml = (subject: string) =>
        new File(
          [
            `From: a@sender.example\r\nTo: b@example.net\r\nSubject: ${subject}\r\nMessage-ID: <${uniqueId("m")}@x>\r\n\r\nHi`,
          ],
          "m.eml",
        );
      const first = await m.storeEmlUpload(userId, eml("one"));
      const second = await m.storeEmlUpload(userId, eml("two"));
      const a = (await m.orchestrator.startPlaybookRun(userId, first.id)).run;
      assert.deepEqual(
        [a.allowThreatIntelLookups, a.allowUrlSubmission, a.allowFileUpload],
        [true, false, false],
      );
      const b = (
        await m.orchestrator.startPlaybookRun(
          userId,
          second.id,
          "USER",
          undefined,
          { allowUrlSubmission: true, allowFileUpload: true },
        )
      ).run;
      assert.deepEqual([b.allowUrlSubmission, b.allowFileUpload], [true, true]);
      const created = await m.prisma.playbookEvent.findFirst({
        where: { runId: b.id, type: "RUN_CREATED" },
      });
      assert.deepEqual(created.detail.consent, {
        allowThreatIntelLookups: true,
        allowUrlSubmission: true,
        allowFileUpload: true,
      });
      // Turning the setting off affects later runs only.
      await m.prisma.user.update({
        where: { id: userId },
        data: { threatIntelLookupsEnabled: false },
      });
      const unchanged = await m.prisma.playbookRun.findUnique({
        where: { id: a.id },
      });
      assert.equal(unchanged.allowThreatIntelLookups, true);
    } finally {
      await m.prisma.user.deleteMany({ where: { id: userId } });
    }
  },
);
