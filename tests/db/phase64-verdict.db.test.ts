import test from "node:test";
import assert from "node:assert/strict";
import {
  loadServerModules,
  skipReason,
  uniqueId,
  startAuthorizedRun,
} from "./helpers";
import { PHISHING_PLAYBOOK } from "../../lib/playbook/definition";
import { createAgentExecutors } from "../../lib/playbook/agent/executor";
import { ScriptedAnalystProvider } from "../../lib/playbook/agent/providers/scripted";
import { mockBackend } from "../../lib/playbook/tools/external";

/*
 * Phase 6.4: the validated verdict is published as soon as the verdict
 * stage completes, and a later documentation failure cannot take it back.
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
    risk: await load("lib/risk/service.ts"),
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

function phishingEml() {
  return new File(
    [
      [
        "Received: from origin.example (origin.example [45.155.205.233]) by mx.example; Mon, 28 Sep 2026 10:00:02 +0000",
        "Authentication-Results: mx.example; spf=fail; dkim=fail; dmarc=fail",
        "From: IT Support <it@external.example>",
        "Reply-To: helpdesk@different.example",
        "To: user@example.net",
        "Subject: URGENT: verify your password",
        `Message-ID: <${uniqueId("m")}@external.example>`,
        "MIME-Version: 1.0",
        "Content-Type: text/html; charset=utf-8",
        "",
        '<p>Your account will be suspended. Verify your password immediately.</p><a href="https://xn--paypl-3ve.example/login">https://paypal.example/login</a>',
      ].join("\r\n"),
    ],
    "phishing.eml",
  );
}

test(
  "the verdict is published before documentation finishes and stands if the documentation stage fails",
  { skip: skipReason },
  async () => {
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
      const email = await m.storeEmlUpload(userId, phishingEml());
      const { run } = await startAuthorizedRun(
        m,
        userId,
        email.id,
        "USER",
        AI_MOCK,
      );
      const executors = {
        ...createAgentExecutors(
          PHISHING_PLAYBOOK.stages,
          new ScriptedAnalystProvider(),
          mockBackend(),
        ),
        post_incident: async () => {
          throw new Error("REPORT_WRITER_DOWN");
        },
      };
      let clock = new Date();
      let published: any = null;
      let last: any = null;
      for (let step = 0; step < 40; step++) {
        last = await m.orchestrator.advancePlaybookRun(run.id, {
          executors,
          now: () => clock,
        });
        if (last.state === "STAGE_DONE" && last.stageId === "verdict") {
          published = await m.prisma.playbookRun.findUnique({
            where: { id: run.id },
          });
          // Verdict available while the run is still active.
          assert(published.verdictAt instanceof Date);
          assert.equal(published.verdict, "MALICIOUS_PHISHING");
          assert.notEqual(published.status, "COMPLETED");
          assert(published.activeKey, "documentation still pending");
          const event = await m.prisma.playbookEvent.findFirst({
            where: { runId: run.id, type: "VERDICT_AVAILABLE" },
          });
          assert.equal(event.detail.verdict, "MALICIOUS_PHISHING");
          assert.equal(event.detail.documentationPending, true);
          // The unified risk assessment already uses the Deep Check.
          const computed = await m.risk.computeRiskAssessment(userId, email.id);
          assert.equal(computed.assessment.coverage, "CONTENT_ANALYZED");
          assert.equal(
            computed.assessment.engines.playbook.detail.runId,
            run.id,
          );
        }
        if (last.state === "RUN_FAILED" || last.state === "RUN_FINISHED") break;
        clock = new Date(clock.getTime() + 3 * 3_600_000);
      }
      assert(published, "verdict was published");
      assert.equal(last.state, "RUN_FAILED");
      const final = await m.prisma.playbookRun.findUnique({
        where: { id: run.id },
      });
      assert.equal(final.status, "FAILED");
      assert.equal(
        final.verdict,
        "MALICIOUS_PHISHING",
        "a documentation failure does not turn the verdict into INCOMPLETE",
      );
      assert.equal(
        final.verdictAt.getTime(),
        published.verdictAt.getTime(),
        "published once",
      );
      const failed = await m.prisma.playbookEvent.findFirst({
        where: { runId: run.id, type: "RUN_FAILED" },
      });
      assert.equal(failed.detail.verdictKeptFrom, "VERDICT_AVAILABLE");
    } finally {
      await m.prisma.user.deleteMany({ where: { id: userId } });
    }
  },
);

test(
  "a run that fails before its verdict stage stays INCOMPLETE and never publishes a verdict",
  { skip: skipReason },
  async () => {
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
      const email = await m.storeEmlUpload(userId, phishingEml());
      const { run } = await startAuthorizedRun(
        m,
        userId,
        email.id,
        "USER",
        AI_MOCK,
      );
      const executors = {
        ...createAgentExecutors(
          PHISHING_PLAYBOOK.stages,
          new ScriptedAnalystProvider(),
          mockBackend(),
        ),
        url_analysis: async () => {
          throw new Error("URL_STAGE_DOWN");
        },
      };
      let clock = new Date();
      let last: any = null;
      for (let step = 0; step < 40; step++) {
        last = await m.orchestrator.advancePlaybookRun(run.id, {
          executors,
          now: () => clock,
        });
        if (last.state === "RUN_FAILED" || last.state === "RUN_FINISHED") break;
        clock = new Date(clock.getTime() + 3 * 3_600_000);
      }
      const final = await m.prisma.playbookRun.findUnique({
        where: { id: run.id },
      });
      assert.equal(final.status, "FAILED");
      assert.equal(final.verdict, "INCOMPLETE");
      assert.equal(final.verdictAt, null);
      assert.equal(
        await m.prisma.playbookEvent.count({
          where: { runId: run.id, type: "VERDICT_AVAILABLE" },
        }),
        0,
      );
    } finally {
      await m.prisma.user.deleteMany({ where: { id: userId } });
    }
  },
);
