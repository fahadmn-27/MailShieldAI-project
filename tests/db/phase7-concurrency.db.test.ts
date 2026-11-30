import test from "node:test";
import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import { mkdirSync, writeFileSync } from "node:fs";
import { loadServerModules, skipReason, uniqueId } from "./helpers";
import { PHISHING_PLAYBOOK } from "../../lib/playbook/definition";
import { createAgentExecutors } from "../../lib/playbook/agent/executor";
import { ScriptedAnalystProvider } from "../../lib/playbook/agent/providers/scripted";
import { mockBackend } from "../../lib/playbook/tools/external";

/*
 * Phase 7 concurrency and local load (automated and SIMULATED: local
 * database, scripted reference policy, mock tools; no external calls).
 */

/* eslint-disable @typescript-eslint/no-explicit-any */
let cached: any = null;
async function modules() {
  if (cached) return cached;
  const { load } = await loadServerModules();
  cached = {
    prisma: (await load("lib/db.ts")).prisma,
    storeEmlUpload: (await load("lib/eml.ts")).storeEmlUpload,
    orchestrator: await load("lib/playbook/orchestrator.ts"),
    authorization: await load("lib/deep-check/authorization.ts"),
    basic: await load("lib/basic/service.ts"),
    tier: await load("lib/tier-context.ts"),
  };
  return cached;
}
test.after(async () => {
  if (cached) await cached.prisma.$disconnect();
});

const AI_MOCK = {
  engine: "AI_AGENT",
  agentProvider: "scripted",
  agentModel: "reference-policy-1",
  toolMode: "mock",
  reason: "TEST",
} as const;

function eml(n: number) {
  return new File(
    [
      [
        `Received: from origin.example (origin.example [198.51.100.${(n % 200) + 1}]) by mx.example; Mon, 30 Nov 2026 10:00:02 +0000`,
        "Authentication-Results: mx.example; spf=fail; dkim=fail; dmarc=fail",
        "From: IT Support <it@external.example>",
        "Reply-To: helpdesk@different.example",
        "To: user@example.net",
        `Subject: URGENT ${n}: verify your password`,
        `Message-ID: <load-${n}-${uniqueId("m")}@external.example>`,
        "MIME-Version: 1.0",
        "Content-Type: text/plain; charset=utf-8",
        "",
        "Your account will be suspended. Verify your password at https://xn--paypl-3ve.example/login",
      ].join("\r\n"),
    ],
    `load-${n}.eml`,
  );
}

async function withUser<T>(work: (userId: string, m: any) => Promise<T>) {
  const m = await modules();
  const userId = uniqueId("user");
  await m.prisma.user.create({
    data: {
      id: userId,
      email: `${userId}@example.test`,
      analysisEnabled: true,
    },
  });
  try {
    return await work(userId, m);
  } finally {
    await m.prisma.user.deleteMany({ where: { id: userId } });
  }
}

test(
  "five concurrent Deep Check starts on one email create at most one active investigation",
  { skip: skipReason },
  async () => {
    await withUser(async (userId, m) => {
      const email = await m.storeEmlUpload(userId, eml(1));
      const outcomes = await Promise.allSettled(
        Array.from({ length: 5 }, async () => {
          const auth = await m.authorization.createDeepCheckAuthorization(
            userId,
            email.id,
            { allowUrlSubmission: false, allowFileUpload: false },
            "PLAYBOOK_ONLY",
          );
          return m.orchestrator.startPlaybookRun(
            userId,
            email.id,
            "USER",
            AI_MOCK,
            {
              authorizationId: auth.id,
            },
          );
        }),
      );
      const active = await m.prisma.playbookRun.count({
        where: { storedEmailId: email.id, activeKey: { not: null } },
      });
      assert.equal(active, 1, "exactly one active investigation");
      const created = outcomes.filter(
        (item) => item.status === "fulfilled" && item.value.created,
      ).length;
      assert.equal(
        created,
        1,
        "one start created it; the others got it or a clear error",
      );
      for (const item of outcomes)
        if (item.status === "rejected")
          assert.match(
            String(item.reason?.message ?? item.reason),
            /^[A-Z_]{3,60}$/,
            "only safe error codes",
          );
    });
  },
);

test(
  "ten concurrent Basic Analyses of one email store a single assessment",
  { skip: skipReason },
  async () => {
    await withUser(async (userId, m) => {
      const email = await m.storeEmlUpload(userId, eml(2));
      await Promise.all(
        Array.from({ length: 10 }, () =>
          m.tier
            .runBasic(() => m.basic.runBasicAnalysis(userId, email.id))
            .catch(() => null),
        ),
      );
      const rows = await m.prisma.basicAssessment.count({
        where: { storedEmailId: email.id },
      });
      assert.equal(rows, 1);
    });
  },
);

test(
  "local load (simulated): 60 Basic Analyses and 10 concurrent Deep Checks complete without errors",
  { skip: skipReason, timeout: 600_000 },
  async () => {
    const extraUsers: string[] = [];
    await withUser(async (userId, m) => {
      const rssBefore = process.memoryUsage().rss;
      // Basic Analysis: 60 emails, 10 at a time.
      const emails = [];
      for (let i = 0; i < 60; i++)
        emails.push(await m.storeEmlUpload(userId, eml(100 + i)));
      const basicLatency: number[] = [];
      let basicErrors = 0;
      for (let i = 0; i < emails.length; i += 10)
        await Promise.all(
          emails.slice(i, i + 10).map(async (email: { id: string }) => {
            const start = performance.now();
            try {
              await m.tier.runBasic(() =>
                m.basic.runBasicAnalysis(userId, email.id),
              );
            } catch {
              basicErrors++;
            }
            basicLatency.push(performance.now() - start);
          }),
        );
      // Deep Checks: 10 investigations at once (scripted policy, mock tools),
      // spread over 5 users because each user may run only a few at a time
      // (ACTIVE_RUN_LIMIT_PER_USER, intended protection).
      const executors = createAgentExecutors(
        PHISHING_PLAYBOOK.stages,
        new ScriptedAnalystProvider(),
        mockBackend(),
      );
      const owners: { owner: string; emailId: string }[] = [];
      for (let u = 0; u < 5; u++) {
        const owner = uniqueId("load");
        extraUsers.push(owner);
        await m.prisma.user.create({
          data: {
            id: owner,
            email: `${owner}@example.test`,
            analysisEnabled: true,
          },
        });
        for (let k = 0; k < 2; k++)
          owners.push({
            owner,
            emailId: (await m.storeEmlUpload(owner, eml(500 + u * 2 + k))).id,
          });
      }
      const deepStart = performance.now();
      const deepLatency: number[] = [];
      const runs = await Promise.all(
        owners.map(async ({ owner, emailId }) => {
          const start = performance.now();
          const auth = await m.authorization.createDeepCheckAuthorization(
            owner,
            emailId,
            { allowUrlSubmission: false, allowFileUpload: false },
            "PLAYBOOK_ONLY",
          );
          const { run } = await m.orchestrator.startPlaybookRun(
            owner,
            emailId,
            "USER",
            AI_MOCK,
            {
              authorizationId: auth.id,
            },
          );
          const result = await m.orchestrator.drivePlaybookRun(
            run.id,
            Date.now() + 600_000,
            { executors },
          );
          deepLatency.push(performance.now() - start);
          return result;
        }),
      );
      const deepTotal = performance.now() - deepStart;
      const finished = await m.prisma.playbookRun.count({
        where: {
          userId: { in: extraUsers },
          status: { in: ["COMPLETED", "COMPLETED_WITH_GAPS"] },
        },
      });
      const pct = (values: number[], p: number) => {
        const sorted = [...values].sort((a, b) => a - b);
        return Math.round(
          sorted[
            Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length))
          ],
        );
      };
      const report = {
        tier: "SIMULATED (local database, scripted reference policy, mock tools; model and network latency not included)",
        basic: {
          emails: emails.length,
          concurrency: 10,
          errors: basicErrors,
          p50Ms: pct(basicLatency, 50),
          p95Ms: pct(basicLatency, 95),
          maxMs: pct(basicLatency, 100),
        },
        deepCheck: {
          concurrent: 10,
          finished,
          totalMs: Math.round(deepTotal),
          p50Ms: pct(deepLatency, 50),
          p95Ms: pct(deepLatency, 95),
        },
        rssGrowthMb: Math.round((process.memoryUsage().rss - rssBefore) / 1e6),
      };
      // The recorded result is only rewritten on request, so ordinary test
      // runs never replace the historical artifact.
      if (process.env.PHASE7_RECORD_LOAD === "1") {
        mkdirSync("evaluation/benchmarks/phase7", { recursive: true });
        writeFileSync(
          "evaluation/benchmarks/phase7/load-local.json",
          `${JSON.stringify(report, null, 2)}\n`,
        );
      }
      console.log(`# load: ${JSON.stringify(report)}`);
      assert.equal(basicErrors, 0);
      assert.equal(
        finished,
        10,
        `all Deep Checks finished: ${JSON.stringify(runs.map((r: any) => r.state))}`,
      );
      assert(report.basic.p95Ms < 5000, "Basic Analysis p95 under 5 s locally");
      await m.prisma.user.deleteMany({ where: { id: { in: extraUsers } } });
    });
  },
);
