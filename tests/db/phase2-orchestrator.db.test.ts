import test from "node:test";
import assert from "node:assert/strict";
import { loadServerModules, skipReason, uniqueId } from "./helpers";

/* eslint-disable @typescript-eslint/no-explicit-any */
type Modules = {
  prisma: any;
  storeEmlUpload: (userId: string, file: File) => Promise<{ id: string }>;
  orchestrator: typeof import("../../lib/playbook/orchestrator");
  stages: typeof import("../../lib/playbook/stages");
};

let cached: Modules | null = null;
async function modules(): Promise<Modules> {
  if (cached) return cached;
  const { load } = await loadServerModules();
  cached = {
    prisma: (await load("lib/db.ts")).prisma,
    storeEmlUpload: (await load("lib/eml.ts")).storeEmlUpload,
    orchestrator: await load("lib/playbook/orchestrator.ts"),
    stages: await load("lib/playbook/stages.ts"),
  };
  return cached;
}

function eml(subject: string, extra = "") {
  return new File(
    [
      [
        "Received: from sender.example (sender.example [8.8.4.4]) by mx.example; Mon, 28 Sep 2026 10:00:02 +0000",
        "Authentication-Results: mx.example; spf=fail; dkim=pass; dmarc=fail",
        "From: Accounts <alerts@sender.example>",
        "Reply-To: capture@different.example",
        "To: user@example.net",
        `Subject: ${subject}`,
        "Message-ID: <" + uniqueId("m") + "@sender.example>",
        "MIME-Version: 1.0",
        "Content-Type: text/plain; charset=utf-8",
        "",
        `Verify your password immediately at https://xn--paypl-3ve.example/login ${extra}`,
      ].join("\r\n"),
    ],
    `${subject}.eml`,
  );
}

async function withUser<T>(work: (userId: string, m: Modules) => Promise<T>) {
  const m = await modules();
  const userId = uniqueId("user");
  await m.prisma.user.create({
    data: { id: userId, email: `${userId}@example.test` },
  });
  try {
    return await work(userId, m);
  } finally {
    await m.prisma.user.deleteMany({ where: { id: userId } });
  }
}

async function runState(m: Modules, runId: string) {
  return m.prisma.playbookRun.findUnique({
    where: { id: runId },
    include: {
      stages: { orderBy: { ordinal: "asc" } },
      events: { orderBy: { sequence: "asc" } },
      evidence: true,
    },
  });
}

test.after(async () => {
  if (cached) await cached.prisma.$disconnect();
});

test(
  "a run executes all seven stages in order with an audit trail and leaves existing data untouched",
  { skip: skipReason },
  async () => {
    await withUser(async (userId, m) => {
      const email = await m.storeEmlUpload(userId, eml("full-run"));
      const before = await m.prisma.storedEmail.findUnique({
        where: { id: email.id },
      });
      const { run, created } = await m.orchestrator.startPlaybookRun(
        userId,
        email.id,
      );
      assert.equal(created, true);
      const result = await m.orchestrator.drivePlaybookRun(
        run.id,
        Date.now() + 600_000,
      );
      assert.deepEqual(result, {
        state: "RUN_FINISHED",
        status: "COMPLETED_WITH_GAPS",
      });

      const state = await runState(m, run.id);
      assert.equal(state.status, "COMPLETED_WITH_GAPS");
      assert.equal(state.verdict, "UNDETERMINED");
      assert.equal(state.activeKey, null);
      assert(state.mandatoryGapCount > 0);
      assert.deepEqual(
        state.stages.map((s: any) => [s.stageId, s.attempts]),
        [
          ["report_intake", 1],
          ["initial_triage", 1],
          ["header_analysis", 1],
          ["url_analysis", 1],
          ["attachment_analysis", 1],
          ["verdict", 1],
          ["post_incident", 1],
        ],
      );
      assert(
        state.stages.every((s: any) =>
          ["COMPLETED", "COMPLETED_WITH_GAPS"].includes(s.status),
        ),
      );
      const started = state.events
        .filter((e: any) => e.type === "STAGE_STARTED")
        .map((e: any) => e.detail.stageId);
      assert.deepEqual(
        started,
        state.stages.map((s: any) => s.stageId),
        "stages started strictly in order",
      );
      assert.equal(state.events[0].type, "RUN_CREATED");
      assert.equal(state.events.at(-1).type, "RUN_COMPLETED");
      const { PHISHING_PLAYBOOK } =
        await import("../../lib/playbook/definition");
      const definedActions = PHISHING_PLAYBOOK.stages.reduce(
        (sum, stage) => sum + stage.requiredActions.length,
        0,
      );
      assert.equal(
        state.events.filter((e: any) => e.type === "ACTION_RECORDED").length,
        definedActions,
        "every defined action is recorded exactly once",
      );
      const keys = state.evidence.map((e: any) => e.dedupKey);
      assert(
        keys.includes("ip:8.8.4.4") &&
          keys.includes("auth:spf") &&
          keys.includes("host:xn--paypl-3ve.example"),
      );
      const header = state.stages[2];
      assert.equal(header.output.spf, "UNKNOWN");
      assert.equal(header.output.receiverReported.spf, "FAIL");

      // Existing analysis data is untouched.
      const after = await m.prisma.storedEmail.findUnique({
        where: { id: email.id },
      });
      assert.equal(after.processingStatus, before.processingStatus);
      assert.equal(
        await m.prisma.analysisReport.count({
          where: { storedEmailId: email.id },
        }),
        0,
      );

      // A finished run is not re-executed.
      assert.deepEqual(await m.orchestrator.advancePlaybookRun(run.id), {
        state: "NOT_DUE",
      });
    });
  },
);

test(
  "starting twice, even concurrently, yields one active run per email",
  { skip: skipReason },
  async () => {
    await withUser(async (userId, m) => {
      const email = await m.storeEmlUpload(userId, eml("idempotent"));
      const results = await Promise.all(
        Array.from({ length: 5 }, () =>
          m.orchestrator.startPlaybookRun(userId, email.id),
        ),
      );
      assert.equal(new Set(results.map((r) => r.run.id)).size, 1);
      assert.equal(results.filter((r) => r.created).length, 1);
      assert.equal(
        await m.prisma.playbookRun.count({
          where: { storedEmailId: email.id },
        }),
        1,
      );
    });
  },
);

test(
  "concurrent workers never run the same stage twice",
  { skip: skipReason },
  async () => {
    await withUser(async (userId, m) => {
      const email = await m.storeEmlUpload(userId, eml("concurrency"));
      const { run } = await m.orchestrator.startPlaybookRun(userId, email.id);
      const results = await Promise.all(
        Array.from({ length: 6 }, () =>
          m.orchestrator.advancePlaybookRun(run.id),
        ),
      );
      assert.equal(results.filter((r) => r.state === "STAGE_DONE").length, 1);
      const state = await runState(m, run.id);
      assert.equal(state.stages[0].attempts, 1);
      assert.equal(state.stages[1].status, "PENDING");
    });
  },
);

test(
  "an interrupted run resumes the interrupted stage without repeating completed work",
  { skip: skipReason },
  async () => {
    await withUser(async (userId, m) => {
      const email = await m.storeEmlUpload(userId, eml("recovery"));
      const { run } = await m.orchestrator.startPlaybookRun(userId, email.id);
      await m.orchestrator.advancePlaybookRun(run.id);
      const first = (await runState(m, run.id)).stages[0];
      const evidenceBefore = await m.prisma.playbookEvidence.count({
        where: { stageRunId: first.id },
      });
      // Simulate a worker that died mid-stage: stage RUNNING, lease expired.
      const stage2 = (await runState(m, run.id)).stages[1];
      await m.prisma.playbookStageRun.update({
        where: { id: stage2.id },
        data: { status: "RUNNING", attempts: 1 },
      });
      await m.prisma.playbookRun.update({
        where: { id: run.id },
        data: {
          status: "RUNNING",
          leaseOwner: "dead-worker",
          leaseUntil: new Date(Date.now() - 1000),
        },
      });
      // A live lease blocks other workers.
      await m.prisma.playbookRun.update({
        where: { id: run.id },
        data: { leaseUntil: new Date(Date.now() + 600_000) },
      });
      assert.deepEqual(await m.orchestrator.advancePlaybookRun(run.id), {
        state: "NOT_DUE",
      });
      await m.prisma.playbookRun.update({
        where: { id: run.id },
        data: { leaseUntil: new Date(Date.now() - 1000) },
      });

      const resumed = await m.orchestrator.processDuePlaybookRuns({
        deadline: Date.now() + 600_000,
        limit: 50,
      });
      assert(
        resumed.some((r) => r.runId === run.id && r.state === "RUN_FINISHED"),
      );
      const state = await runState(m, run.id);
      assert.equal(state.status, "COMPLETED_WITH_GAPS");
      assert.equal(
        state.stages[0].attempts,
        1,
        "completed stage was not re-executed",
      );
      assert.equal(
        state.stages[0].completedAt.getTime(),
        first.completedAt.getTime(),
      );
      assert.equal(
        await m.prisma.playbookEvidence.count({
          where: { stageRunId: first.id },
        }),
        evidenceBefore,
      );
      assert.equal(state.stages[1].attempts, 2);
      assert(
        state.events.some(
          (e: any) =>
            e.type === "STAGE_RECOVERED" &&
            e.detail.stageId === "initial_triage",
        ),
      );
    });
  },
);

test(
  "a failing service is retried with backoff, then fails the run as INCOMPLETE, and resumes on request",
  { skip: skipReason },
  async () => {
    await withUser(async (userId, m) => {
      const email = await m.storeEmlUpload(userId, eml("retry"));
      const { run } = await m.orchestrator.startPlaybookRun(userId, email.id);
      const failing = {
        ...m.stages.STAGE_EXECUTORS,
        header_analysis: async () => {
          throw new Error("SERVICE_UNAVAILABLE");
        },
      };
      let clock = new Date();
      const at = () => clock;
      const advance = () =>
        m.orchestrator.advancePlaybookRun(run.id, {
          executors: failing,
          now: at,
        });
      assert.equal((await advance()).state, "STAGE_DONE");
      assert.equal((await advance()).state, "STAGE_DONE");
      assert.deepEqual(await advance(), {
        state: "RETRY_SCHEDULED",
        stageId: "header_analysis",
        errorCode: "SERVICE_UNAVAILABLE",
      });
      let state = await runState(m, run.id);
      assert.equal(state.status, "WAITING");
      assert.equal(state.stages[2].status, "WAITING_RETRY");
      assert.equal(state.nextRunAt.getTime(), clock.getTime() + 60_000);
      assert.deepEqual(
        await advance(),
        { state: "NOT_DUE" },
        "not retried before the backoff",
      );

      clock = new Date(clock.getTime() + 61_000);
      assert.equal((await advance()).state, "RETRY_SCHEDULED");
      clock = new Date(clock.getTime() + 301_000);
      assert.deepEqual(await advance(), {
        state: "RUN_FAILED",
        errorCode: "SERVICE_UNAVAILABLE",
      });
      state = await runState(m, run.id);
      assert.equal(state.status, "FAILED");
      assert.equal(state.verdict, "INCOMPLETE");
      assert.equal(state.activeKey, null);
      assert.equal(state.stages[2].status, "FAILED");
      assert.equal(
        state.stages[3].status,
        "PENDING",
        "later stages were never run",
      );
      const stage1Evidence = await m.prisma.playbookEvidence.count({
        where: { stageRunId: state.stages[0].id },
      });

      await m.orchestrator.retryPlaybookRun(userId, run.id);
      const finished = await m.orchestrator.drivePlaybookRun(
        run.id,
        Date.now() + 600_000,
      );
      assert.equal(finished.state, "RUN_FINISHED");
      state = await runState(m, run.id);
      assert.deepEqual(
        state.stages.slice(0, 3).map((s: any) => s.attempts),
        [1, 1, 1],
        "completed stages kept; failed stage restarted",
      );
      assert.equal(
        await m.prisma.playbookEvidence.count({
          where: { stageRunId: state.stages[0].id },
        }),
        stage1Evidence,
      );
      const types = state.events.map((e: any) => e.type);
      for (const type of [
        "STAGE_RETRY_SCHEDULED",
        "STAGE_FAILED",
        "RUN_FAILED",
        "RUN_RETRY_REQUESTED",
        "RUN_COMPLETED",
      ])
        assert(types.includes(type), type);
    });
  },
);

test(
  "runs are private to their owner and can be cancelled only by them",
  { skip: skipReason },
  async () => {
    await withUser(async (owner, m) => {
      await withUser(async (other) => {
        const email = await m.storeEmlUpload(owner, eml("ownership"));
        await assert.rejects(
          () => m.orchestrator.startPlaybookRun(other, email.id),
          /EMAIL_NOT_FOUND/,
        );
        const { run } = await m.orchestrator.startPlaybookRun(owner, email.id);
        assert.equal(
          await m.orchestrator.getPlaybookRunForUser(other, run.id),
          null,
        );
        await assert.rejects(
          () => m.orchestrator.cancelPlaybookRun(other, run.id),
          /PLAYBOOK_RUN_NOT_FOUND/,
        );
        await assert.rejects(
          () => m.orchestrator.retryPlaybookRun(other, run.id),
          /PLAYBOOK_RUN_NOT_FOUND/,
        );
        assert(await m.orchestrator.getPlaybookRunForUser(owner, run.id));

        await m.orchestrator.cancelPlaybookRun(owner, run.id);
        assert.deepEqual(await m.orchestrator.advancePlaybookRun(run.id), {
          state: "NOT_DUE",
        });
        const state = await runState(m, run.id);
        assert.equal(state.status, "CANCELLED");
        assert.equal(state.verdict, "INCOMPLETE");
        const again = await m.orchestrator.startPlaybookRun(owner, email.id);
        assert.equal(
          again.created,
          true,
          "a new run can start after cancellation",
        );
      });
    });
  },
);

test(
  "active runs per user are limited and investigation data is deleted with the email",
  { skip: skipReason },
  async () => {
    await withUser(async (userId, m) => {
      const emails: { id: string }[] = [];
      for (let i = 0; i < 6; i++)
        emails.push(
          await m.storeEmlUpload(userId, eml(`limit-${i}`, String(i))),
        );
      const runs: { id: string }[] = [];
      for (let i = 0; i < 5; i++)
        runs.push(
          (await m.orchestrator.startPlaybookRun(userId, emails[i].id)).run,
        );
      await assert.rejects(
        () => m.orchestrator.startPlaybookRun(userId, emails[5].id),
        /PLAYBOOK_ACTIVE_LIMIT_REACHED/,
      );

      await m.orchestrator.drivePlaybookRun(runs[0].id, Date.now() + 600_000);
      assert(
        await m.prisma.playbookEvidence.count({ where: { runId: runs[0].id } }),
      );
      await m.prisma.storedEmail.delete({ where: { id: emails[0].id } });
      assert.equal(
        await m.prisma.playbookRun.count({ where: { id: runs[0].id } }),
        0,
      );
      assert.equal(
        await m.prisma.playbookEvent.count({ where: { runId: runs[0].id } }),
        0,
      );
      assert.equal(
        await m.prisma.playbookEvidence.count({ where: { runId: runs[0].id } }),
        0,
      );
    });
  },
);
