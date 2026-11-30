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
import type { AgentModelProvider } from "../../lib/playbook/agent/model";
import { presentRun } from "../../lib/investigation/view";

/* eslint-disable @typescript-eslint/no-explicit-any */
let cached: any = null;
async function modules() {
  if (cached) return cached;
  const { load } = await loadServerModules();
  cached = {
    prisma: (await load("lib/db.ts")).prisma,
    storeEmlUpload: (await load("lib/eml.ts")).storeEmlUpload,
    orchestrator: await load("lib/playbook/orchestrator.ts"),
  };
  return cached;
}
test.after(async () => {
  if (cached) await cached.prisma.$disconnect();
});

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

async function withUser<T>(
  work: (userId: string, m: any) => Promise<T>,
  consent = true,
) {
  const m = await modules();
  const userId = uniqueId("user");
  await m.prisma.user.create({
    data: {
      id: userId,
      email: `${userId}@example.test`,
      analysisEnabled: consent,
    },
  });
  try {
    return await work(userId, m);
  } finally {
    await m.prisma.user.deleteMany({ where: { id: userId } });
  }
}

const AI_MOCK = {
  engine: "AI_AGENT",
  agentProvider: "scripted",
  agentModel: "reference-policy-1",
  toolMode: "mock",
  reason: "TEST",
} as const;

test(
  "the agent runs only with a configured provider and the user's AI-analysis consent",
  { skip: skipReason },
  async () => {
    await modules();
    const keys = [
      "DEEPSEEK_API_KEY",
      "DEEPSEEK_MODEL",
      "PLAYBOOK_AGENT_PROVIDER",
      "PLAYBOOK_AGENT_DAILY_LIMIT",
    ];
    const saved = Object.fromEntries(
      keys.map((key) => [key, process.env[key]]),
    );
    try {
      delete process.env.DEEPSEEK_API_KEY;
      delete process.env.PLAYBOOK_AGENT_PROVIDER;
      await withUser(async (userId, m) => {
        const email = await m.storeEmlUpload(userId, phishingEml());
        const { run } = await startAuthorizedRun(m, userId, email.id);
        assert.equal(run.engine, "LOCAL_COLLECTORS");
        const created = await m.prisma.playbookEvent.findFirst({
          where: { runId: run.id, type: "RUN_CREATED" },
        });
        assert.equal(created.detail.engineReason, "AGENT_NOT_CONFIGURED");
      }, true);

      process.env.DEEPSEEK_API_KEY = "test-key-not-used";
      process.env.DEEPSEEK_MODEL = "deepseek-flash";
      await withUser(async (userId, m) => {
        const email = await m.storeEmlUpload(userId, phishingEml());
        const { run } = await startAuthorizedRun(m, userId, email.id);
        assert.equal(
          run.engine,
          "LOCAL_COLLECTORS",
          "no consent, no email content sent to a model",
        );
      }, false);

      process.env.PLAYBOOK_AGENT_DAILY_LIMIT = "1";
      await withUser(async (userId, m) => {
        const first = await m.storeEmlUpload(userId, phishingEml());
        const second = await m.storeEmlUpload(userId, phishingEml());
        const { run } = await startAuthorizedRun(m, userId, first.id);
        assert.deepEqual(
          [run.engine, run.agentProvider, run.agentModel],
          ["AI_AGENT", "deepseek", "deepseek-flash"],
        );
        await assert.rejects(
          () => startAuthorizedRun(m, userId, second.id),
          /PLAYBOOK_DAILY_LIMIT_REACHED/,
        );
      }, true);
    } finally {
      for (const [key, value] of Object.entries(saved))
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
    }
  },
);

test(
  "an AI-driven run selects tools, records evidence and live audit events, and proposes approval-gated actions",
  { skip: skipReason },
  async () => {
    await withUser(async (userId, m) => {
      const email = await m.storeEmlUpload(userId, phishingEml());
      const before = await m.prisma.storedEmail.findUnique({
        where: { id: email.id },
      });
      const { run } = await startAuthorizedRun(
        m,
        userId,
        email.id,
        "USER",
        AI_MOCK,
      );
      const executors = createAgentExecutors(
        PHISHING_PLAYBOOK.stages,
        new ScriptedAnalystProvider(),
        mockBackend(),
      );
      const result = await m.orchestrator.drivePlaybookRun(
        run.id,
        Date.now() + 600_000,
        { executors },
      );
      assert.equal(result.state, "RUN_FINISHED");

      const view = await m.orchestrator.getPlaybookRunForUser(userId, run.id);
      assert.equal(view.engine, "AI_AGENT");
      assert.equal(view.verdict, "MALICIOUS_PHISHING");
      assert.equal(
        view.simulated,
        true,
        "mock tool data is flagged on the run",
      );
      const keys = view.stages.flatMap((stage: any) =>
        stage.evidence.map((item: any) => item.dedupKey),
      );
      for (const key of [
        "iprep:45.155.205.233",
        "urlrep:https://xn--paypl-3ve.example/login",
        "authverify:spf",
        "auth:spf",
      ])
        assert(keys.includes(key), key);
      const verdict = view.stages.find(
        (stage: any) => stage.stageId === "verdict",
      );
      assert(
        verdict.output.recommendedActions.every(
          (item: any) =>
            item.requiresApproval === true && item.status === "PROPOSED",
        ),
      );
      assert(verdict.output.evidenceRefs.length > 0);

      const types = view.events.map(
        (event: any) => `${event.actor}:${event.type}`,
      );
      for (const type of [
        "TOOL:TOOL_CALLED",
        "AGENT:AGENT_ACTION_RECORDED",
        "AGENT:AGENT_VERDICT_SUBMITTED",
        "AGENT:AGENT_STAGE_COMPLETED",
        "SYSTEM:RUN_COMPLETED",
      ])
        assert(types.includes(type), type);
      const toolEvents = await m.prisma.playbookEvent.count({
        where: {
          runId: run.id,
          type: "TOOL_CALLED",
          stageRunId: { not: null },
        },
      });
      assert(toolEvents >= 15, "live tool events are attached to their stage");

      // The Behavioral and Indicator engines' data is untouched.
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
    });
  },
);

test(
  "a failing model provider retries with a safe error code and never yields a verdict",
  { skip: skipReason },
  async () => {
    await withUser(async (userId, m) => {
      const email = await m.storeEmlUpload(userId, phishingEml());
      const { run } = await startAuthorizedRun(
        m,
        userId,
        email.id,
        "USER",
        AI_MOCK,
      );
      const failing: AgentModelProvider = {
        provider: "x",
        model: "x",
        rates: { input: null, output: null },
        startSession: () => ({
          next: async () =>
            Promise.reject(
              new Error("upstream said: Subject URGENT verify password"),
            ),
        }),
      };
      const executors = createAgentExecutors(
        PHISHING_PLAYBOOK.stages,
        failing,
        mockBackend(),
      );
      const result = await m.orchestrator.advancePlaybookRun(run.id, {
        executors,
      });
      assert.deepEqual(result, {
        state: "RETRY_SCHEDULED",
        stageId: "report_intake",
        errorCode: "AGENT_PROVIDER_ERROR",
      });
      const state = await m.prisma.playbookRun.findUnique({
        where: { id: run.id },
      });
      assert.equal(state.verdict, null);
      assert.equal(state.status, "WAITING");
    });
  },
);

function routineEml(originIp: string) {
  return new File(
    [
      [
        `Received: from sender.example (sender.example [${originIp}]) by mx.example; Mon, 28 Sep 2026 10:00:02 +0000`,
        "Authentication-Results: mx.example; spf=pass; dkim=pass; dmarc=pass",
        "Return-Path: <bounce@sender.example>",
        "From: Team <team@sender.example>",
        "To: user@example.net",
        "Subject: Monthly project update",
        `Message-ID: <${uniqueId("m")}@sender.example>`,
        "MIME-Version: 1.0",
        "Content-Type: text/html; charset=utf-8",
        "",
        '<p>Here is the monthly update.</p><a href="https://news.sender.example/update">Read the update</a>',
      ].join("\r\n"),
    ],
    "routine.eml",
  );
}

test(
  "a documentation gap keeps a justified BENIGN; UNKNOWN security evidence does not",
  { skip: skipReason },
  async () => {
    await withUser(async (userId, m) => {
      const scripted = createAgentExecutors(
        PHISHING_PLAYBOOK.stages,
        new ScriptedAnalystProvider(),
        mockBackend(),
      );
      const failingDocs = async () => ({
        actions: [
          {
            actionId: "record_iocs",
            outcome: "NOT_PERFORMED" as const,
            reason: "TOOL_ERROR" as const,
            summary: "recorder failed",
          },
          {
            actionId: "write_report",
            outcome: "PERFORMED" as const,
            summary: "saved",
          },
        ],
        evidence: [],
        output: {},
      });

      const clean = await m.storeEmlUpload(userId, routineEml("8.8.4.4"));
      const first = (
        await startAuthorizedRun(m, userId, clean.id, "USER", AI_MOCK)
      ).run;
      await m.orchestrator.drivePlaybookRun(first.id, Date.now() + 600_000, {
        executors: { ...scripted, post_incident: failingDocs },
      });
      const firstRun = await m.prisma.playbookRun.findUnique({
        where: { id: first.id },
      });
      assert.deepEqual(
        [firstRun.status, firstRun.verdict],
        ["COMPLETED_WITH_GAPS", "BENIGN"],
      );
      const done = await m.prisma.playbookEvent.findFirst({
        where: { runId: first.id, type: "RUN_COMPLETED" },
      });
      assert.equal(done.detail.securityGapCount, 0);
      assert.equal(done.detail.documentationGapCount, 1);
      assert.deepEqual(done.detail.unknownSecurityEvidence, []);

      const unknown = await m.storeEmlUpload(userId, routineEml("9.9.9.9"));
      const second = (
        await startAuthorizedRun(m, userId, unknown.id, "USER", AI_MOCK)
      ).run;
      await m.orchestrator.drivePlaybookRun(second.id, Date.now() + 600_000, {
        executors: scripted,
      });
      const secondRun = await m.prisma.playbookRun.findUnique({
        where: { id: second.id },
      });
      assert.equal(secondRun.verdict, "INCONCLUSIVE");
      const secondDone = await m.prisma.playbookEvent.findFirst({
        where: { runId: second.id, type: "RUN_COMPLETED" },
      });
      assert(
        secondDone.detail.unknownSecurityEvidence.includes("iprep:9.9.9.9"),
      );
    }, true);
  },
);

test(
  "the browser view hides model text and records action approvals without executing anything",
  { skip: skipReason },
  async () => {
    await withUser(async (userId, m) => {
      const email = await m.storeEmlUpload(userId, phishingEml());
      const { run } = await startAuthorizedRun(
        m,
        userId,
        email.id,
        "USER",
        AI_MOCK,
      );
      const executors = createAgentExecutors(
        PHISHING_PLAYBOOK.stages,
        new ScriptedAnalystProvider(),
        mockBackend(),
      );
      await m.orchestrator.drivePlaybookRun(run.id, Date.now() + 600_000, {
        executors,
      });
      const raw = await m.orchestrator.getPlaybookRunForUser(userId, run.id);
      const latest = await m.orchestrator.latestPlaybookRunForEmail(
        userId,
        email.id,
      );
      assert.equal(latest.id, run.id);
      const view = presentRun(raw);
      const json = JSON.stringify(view);
      assert(!json.includes('"trace"'), "agent turn text is not sent");
      assert(!json.includes('"args"'), "tool arguments are not sent");
      assert.equal(view.simulated, true);
      assert(
        view.stages
          .flatMap((stage) => stage.evidence)
          .filter((item) => item.source.startsWith("mock."))
          .every((item) => item.provenance === "SIMULATED"),
      );
      assert(view.recommendedActions.length > 0);
      assert(
        view.recommendedActions.every(
          (item) => item.status === "PENDING_APPROVAL",
        ),
      );

      const before = await m.prisma.storedEmail.findUnique({
        where: { id: email.id },
      });
      const first = view.recommendedActions[0];
      const result = await m.orchestrator.decidePlaybookAction(
        userId,
        run.id,
        first.id,
        "APPROVED",
      );
      assert.equal(result.executed, false);
      await assert.rejects(
        () =>
          m.orchestrator.decidePlaybookAction(
            userId,
            run.id,
            first.id,
            "DECLINED",
          ),
        /ACTION_ALREADY_DECIDED/,
      );
      await assert.rejects(
        () =>
          m.orchestrator.decidePlaybookAction(
            userId,
            run.id,
            "a999",
            "APPROVED",
          ),
        /ACTION_NOT_FOUND/,
      );
      await assert.rejects(
        () =>
          m.orchestrator.decidePlaybookAction(
            `${userId}-other`,
            run.id,
            first.id,
            "APPROVED",
          ),
        /PLAYBOOK_RUN_NOT_FOUND/,
      );
      const after = presentRun(
        await m.orchestrator.getPlaybookRunForUser(userId, run.id),
      );
      assert.equal(after.recommendedActions[0].status, "APPROVED");
      const stored = await m.prisma.storedEmail.findUnique({
        where: { id: email.id },
      });
      assert.deepEqual(
        stored,
        before,
        "approving changed nothing on the email",
      );
      const events = await m.prisma.playbookEvent.findMany({
        where: { runId: run.id, type: "USER_ACTION_APPROVED" },
      });
      assert.equal(events.length, 1);
      assert.equal(events[0].actor, "USER");
      assert.equal((events[0].detail as any).executed, false);
    });
  },
);

test(
  "withdrawing AI consent stops an agent run before its next model call",
  { skip: skipReason },
  async () => {
    await withUser(async (userId, m) => {
      const email = await m.storeEmlUpload(userId, phishingEml());
      const { run } = await startAuthorizedRun(
        m,
        userId,
        email.id,
        "USER",
        AI_MOCK,
      );
      let modelCalls = 0;
      const counting: AgentModelProvider = {
        provider: "x",
        model: "x",
        rates: { input: null, output: null },
        startSession: () => ({
          next: async () => {
            modelCalls++;
            throw new Error("not reached");
          },
        }),
      };
      const executors = createAgentExecutors(
        PHISHING_PLAYBOOK.stages,
        counting,
        mockBackend(),
      );
      await m.prisma.user.update({
        where: { id: userId },
        data: { analysisEnabled: false },
      });
      const result = await m.orchestrator.advancePlaybookRun(run.id, {
        executors,
      });
      assert.equal(result.state, "RUN_FAILED");
      assert.equal(modelCalls, 0);
      const state = await m.prisma.playbookRun.findUnique({
        where: { id: run.id },
      });
      assert.equal(state.errorCode, "ANALYSIS_CONSENT_WITHDRAWN");
      assert.notEqual(state.verdict, "BENIGN");
    }, true);
  },
);
