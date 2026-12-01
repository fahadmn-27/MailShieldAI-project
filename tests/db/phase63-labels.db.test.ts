import test from "node:test";
import assert from "node:assert/strict";
import { loadServerModules, skipReason, uniqueId } from "./helpers";
import { PHISHING_HEADERS, assertMetadataOnly, fakeGmail } from "./fake-gmail";

/*
 * Phase 6.5: the website Gmail integration (monitoring, import, labels,
 * website Gmail Deep Check) is dormant by default. These tests cover that
 * preserved implementation in its explicitly re-activated mode, so it stays
 * correct for future activation. Assertions are unchanged. The dormant
 * default is tested in tests/db/phase65-least-privilege.db.test.ts.
 */
process.env.GMAIL_MONITORING_ENABLED = "true";
process.env.GMAIL_RESTRICTED_SCOPES_VERIFIED = "true";

/*
 * Phase 6.3: Gmail security labels against a local fake Gmail API.
 */

/* eslint-disable @typescript-eslint/no-explicit-any */
const CANARY = `CANARY-${uniqueId("labels")}`;
const MODIFY =
  "https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/gmail.modify";

let modules: any = null;
async function load() {
  if (modules) return modules;
  const { load } = await loadServerModules();
  modules = {
    prisma: (await load("lib/db.ts")).prisma,
    encryptSecret: (await load("lib/token-crypto.ts")).encryptSecret,
    monitor: await load("lib/gmail/monitor.ts"),
    labels: await load("lib/gmail/labels.ts"),
    basic: await load("lib/basic/service.ts"),
    tier: await load("lib/tier-context.ts"),
  };
  return modules;
}

function env(root: string) {
  const values: Record<string, string> = {
    GMAIL_API_TEST_ROOT_URL: root,
    GOOGLE_CLIENT_ID: process.env.GOOGLE_CLIENT_ID || "test-client",
    GOOGLE_CLIENT_SECRET: process.env.GOOGLE_CLIENT_SECRET || "test-secret",
    APP_URL: process.env.APP_URL || "http://127.0.0.1:3000",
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

async function setup(
  m: any,
  options: {
    labelsEnabled?: boolean;
    scopes?: string;
    labelOptions?: Record<string, unknown>;
  } = {},
) {
  const fake = await fakeGmail({
    canary: CANARY,
    headers: PHISHING_HEADERS,
    messageIds: ["msg-1"],
    messageLabels: { "msg-1": ["INBOX", "Label_user_work"] },
    labels: [{ id: "Label_user_work", name: "Work", type: "user" }],
    ...options.labelOptions,
  });
  const restore = env(fake.root);
  const userId = uniqueId("user");
  await m.prisma.user.create({
    data: { id: userId, email: `${userId}@example.test` },
  });
  const connection = await m.prisma.gmailConnection.create({
    data: {
      userId,
      mailboxEmail: `${userId}@example.test`,
      accessTokenEncrypted: m.encryptSecret("fake-access-token"),
      tokenExpiresAt: new Date(Date.now() + 3_600_000),
      status: "CONNECTED",
      historyId: "100",
      monitoringEnabled: true,
      watchExpiresAt: new Date(Date.now() + 5 * 24 * 3_600_000),
      watchRenewedAt: new Date(),
      grantedScopes: options.scopes ?? MODIFY,
      labelsEnabled: options.labelsEnabled ?? true,
    },
  });
  return { fake, restore, userId, connectionId: connection.id };
}

const labelCalls = (seen: any[]) =>
  seen.filter((item) => /\/labels|\/modify$/.test(item.path));
const nameOf = (fake: any, id: string) =>
  fake.state.labels.find((label: any) => label.id === id)?.name;
const labelsOn = (fake: any, message = "msg-1") =>
  (fake.state.messageLabels[message] ?? [])
    .map((id: string) => nameOf(fake, id) ?? id)
    .sort();

async function cleanup(m: any, ctx: any) {
  ctx.restore();
  ctx.fake.server.close();
  await m.prisma.user.delete({ where: { id: ctx.userId } }).catch(() => {});
}

test(
  "labels are applied automatically after Basic Analysis, only MailShield's, without reading content",
  { skip: skipReason },
  async () => {
    const m = await load();
    const ctx = await setup(m);
    try {
      await m.monitor.processMailbox(ctx.userId, "PUSH");
      const email = await m.prisma.storedEmail.findFirst({
        where: { userId: ctx.userId },
      });
      assert.equal(email.gmailLabelStatus, "APPLIED");
      assert.equal(email.gmailLabelBasis, "BASIC");
      assert.deepEqual(email.gmailLabelKeys, ["HIGH_RISK"]);
      assert.deepEqual(labelsOn(ctx.fake), [
        "INBOX",
        "MailShield/High Risk",
        "Work",
      ]);
      // Parent and six labels were created, with colours.
      const created = ctx.fake.state.labels.filter((label: any) =>
        label.name.startsWith("MailShield"),
      );
      assert.equal(created.length, 7);
      assert(
        created
          .filter((label: any) => label.name !== "MailShield")
          .every((label: any) => label.color),
      );
      // Label reads use format=minimal; no content request at all.
      assertMetadataOnly(ctx.fake.seen);
      assert(
        ctx.fake.seen
          .filter((item: any) => item.path.endsWith("/messages/msg-1"))
          .some((item: any) => item.query.format?.[0] === "minimal"),
      );
      // Idempotent: a second sync makes no Gmail modification.
      await m.labels.markLabelPending(email.id);
      const before = ctx.fake.seen.filter((item: any) =>
        item.path.endsWith("/modify"),
      ).length;
      assert.equal(
        await m.labels.syncEmailLabel(ctx.userId, email.id),
        "APPLIED",
      );
      assert.equal(
        ctx.fake.seen.filter((item: any) => item.path.endsWith("/modify"))
          .length,
        before,
        "nothing to change",
      );
      assert.deepEqual(labelsOn(ctx.fake), [
        "INBOX",
        "MailShield/High Risk",
        "Work",
      ]);
    } finally {
      await cleanup(m, ctx);
    }
  },
);

test(
  "without label consent or permission, nothing is written to Gmail",
  { skip: skipReason },
  async () => {
    const m = await load();
    for (const [options, status] of [
      [{ labelsEnabled: false }, "DISABLED"],
      [
        { scopes: "https://www.googleapis.com/auth/gmail.readonly" },
        "PERMISSION_REQUIRED",
      ],
    ] as const) {
      const ctx = await setup(m, options as any);
      try {
        await m.monitor.processMailbox(ctx.userId, "PUSH");
        const email = await m.prisma.storedEmail.findFirst({
          where: { userId: ctx.userId },
        });
        assert.equal(
          await m.labels.syncEmailLabel(ctx.userId, email.id),
          status,
        );
        assert.deepEqual(labelCalls(ctx.fake.seen), [], "no label request");
        assert.deepEqual(labelsOn(ctx.fake), ["INBOX", "Work"]);
      } finally {
        await cleanup(m, ctx);
      }
    }
  },
);

test(
  "a Deep Check result replaces the Basic label, Malicious needs confirmed evidence, and stale Basic results never overwrite it",
  { skip: skipReason },
  async () => {
    const m = await load();
    const ctx = await setup(m, {
      labelOptions: {
        labels: [
          { id: "Label_user_work", name: "Work", type: "user" },
          { id: "legacy-high", name: "MailShield - High Risk", type: "user" },
        ],
        messageLabels: { "msg-1": ["INBOX", "Label_user_work", "legacy-high"] },
      },
    });
    try {
      await m.monitor.processMailbox(ctx.userId, "PUSH");
      const email = await m.prisma.storedEmail.findFirst({
        where: { userId: ctx.userId },
      });
      assert.deepEqual(
        labelsOn(ctx.fake),
        ["INBOX", "MailShield/High Risk", "Work"],
        "legacy label replaced",
      );
      // A finished Deep Check with confirmed malicious (live, not simulated) evidence.
      const sha = "a".repeat(64);
      const run = await m.prisma.playbookRun.create({
        data: {
          userId: ctx.userId,
          storedEmailId: email.id,
          playbookId: "phishing-analysis",
          playbookVersion: "1.2.0",
          status: "COMPLETED",
          verdict: "MALICIOUS_PHISHING",
          trigger: "USER",
          completedAt: new Date(),
          stages: {
            create: [
              {
                stageId: "attachment_analysis",
                ordinal: 5,
                maxAttempts: 3,
                status: "COMPLETED",
              },
            ],
          },
        },
        include: { stages: true },
      });
      await m.prisma.playbookEvidence.create({
        data: {
          runId: run.id,
          stageRunId: run.stages[0].id,
          stageId: "attachment_analysis",
          actionId: "hash_reputation",
          kind: "filerep",
          dedupKey: `filerep:${sha}`,
          value: "MALICIOUS",
          observation: "MALICIOUS",
          source: "virustotal",
          detail: { simulated: false },
        },
      });
      await m.labels.markLabelPending(email.id);
      assert.equal(
        await m.labels.syncEmailLabel(ctx.userId, email.id),
        "APPLIED",
      );
      assert.deepEqual(labelsOn(ctx.fake), [
        "INBOX",
        "MailShield/Deep Checked",
        "MailShield/Malicious",
        "Work",
      ]);
      let row = await m.prisma.storedEmail.findUnique({
        where: { id: email.id },
      });
      assert.equal(row.gmailLabelBasis, "DEEP_CHECK");
      // A later Basic Analysis (new lookups, new assessment) does not overwrite it.
      await m.tier.runBasic(() =>
        m.basic.runBasicAnalysis(ctx.userId, email.id, {
          lookupIp: async () => ({
            status: "OK",
            source: "t",
            data: { verdict: "CLEAN" },
          }),
          lookupDomain: async () => ({
            status: "OK",
            source: "t",
            data: { verdict: "CLEAN" },
          }),
          verifySpf: async () => "PASS",
        }),
      );
      await m.prisma.user.update({
        where: { id: ctx.userId },
        data: { threatIntelLookupsEnabled: true },
      });
      await m.tier.runBasic(() =>
        m.basic.runBasicAnalysis(ctx.userId, email.id, {
          lookupIp: async () => ({
            status: "OK",
            source: "t",
            data: { verdict: "CLEAN" },
          }),
          lookupDomain: async () => ({
            status: "OK",
            source: "t",
            data: { verdict: "CLEAN" },
          }),
          verifySpf: async () => "PASS",
        }),
      );
      await m.labels.syncPendingLabels(ctx.userId);
      assert.deepEqual(labelsOn(ctx.fake), [
        "INBOX",
        "MailShield/Deep Checked",
        "MailShield/Malicious",
        "Work",
      ]);
      // A simulated malicious result is never Malicious.
      await m.prisma.playbookEvidence.updateMany({
        where: { runId: run.id },
        data: { detail: { simulated: true }, source: "mock.virustotal" },
      });
      await m.labels.markLabelPending(email.id);
      await m.labels.syncEmailLabel(ctx.userId, email.id);
      row = await m.prisma.storedEmail.findUnique({ where: { id: email.id } });
      assert(!row.gmailLabelKeys.includes("MALICIOUS"));
      assert(row.gmailLabelKeys.includes("DEEP_CHECKED"));
      assertMetadataOnly(ctx.fake.seen);
    } finally {
      await cleanup(m, ctx);
    }
  },
);

test(
  "label creation falls back without colour, recovers deleted labels, and handles revoked tokens and missing permissions",
  { skip: skipReason },
  async () => {
    const m = await load();
    // Gmail rejects the colours: labels are created without them.
    let ctx = await setup(m, { labelOptions: { rejectLabelColors: true } });
    try {
      await m.monitor.processMailbox(ctx.userId, "PUSH");
      const email = await m.prisma.storedEmail.findFirst({
        where: { userId: ctx.userId },
      });
      assert.equal(email.gmailLabelStatus, "APPLIED");
      assert.deepEqual(labelsOn(ctx.fake), [
        "INBOX",
        "MailShield/High Risk",
        "Work",
      ]);
      // The user deletes MailShield's labels in Gmail: the cached IDs fail
      // (400) and the labels are recreated.
      ctx.fake.state.labels = ctx.fake.state.labels.filter(
        (label: any) => !label.name.startsWith("MailShield"),
      );
      ctx.fake.state.messageLabels["msg-1"] = ["INBOX", "Label_user_work"];
      await m.labels.markLabelPending(email.id);
      assert.equal(
        await m.labels.syncEmailLabel(ctx.userId, email.id),
        "APPLIED",
      );
      assert.deepEqual(labelsOn(ctx.fake), [
        "INBOX",
        "MailShield/High Risk",
        "Work",
      ]);
    } finally {
      await cleanup(m, ctx);
    }
    for (const [labelStatus, status, connectionStatus] of [
      [401, "RECONNECT_REQUIRED", "RECONNECT_REQUIRED"],
      [403, "PERMISSION_REQUIRED", "CONNECTED"],
      [503, "FAILED", "CONNECTED"],
    ] as const) {
      ctx = await setup(m, { labelOptions: { labelStatus } });
      try {
        await m.monitor.processMailbox(ctx.userId, "PUSH");
        const email = await m.prisma.storedEmail.findFirst({
          where: { userId: ctx.userId },
        });
        assert.equal(email.gmailLabelStatus, status, String(labelStatus));
        const connection = await m.prisma.gmailConnection.findUnique({
          where: { userId: ctx.userId },
        });
        assert.equal(connection.status, connectionStatus);
        if (status === "FAILED")
          assert.equal(email.gmailLabelRetries, 1, "retried later");
        if (status === "RECONNECT_REQUIRED")
          assert.equal(connection.monitoringEnabled, false);
      } finally {
        await cleanup(m, ctx);
      }
    }
  },
);

test(
  "turning labels off and removing them removes only MailShield's labels",
  { skip: skipReason },
  async () => {
    const m = await load();
    const ctx = await setup(m);
    try {
      await m.monitor.processMailbox(ctx.userId, "PUSH");
      assert.deepEqual(labelsOn(ctx.fake), [
        "INBOX",
        "MailShield/High Risk",
        "Work",
      ]);
      await m.prisma.gmailConnection.update({
        where: { userId: ctx.userId },
        data: { labelsEnabled: false },
      });
      const result = await m.labels.removeMailShieldLabels(ctx.userId);
      assert.equal(result.removed, 1);
      assert.deepEqual(labelsOn(ctx.fake), ["INBOX", "Work"]);
      const email = await m.prisma.storedEmail.findFirst({
        where: { userId: ctx.userId },
      });
      assert.deepEqual(email.gmailLabelKeys, []);
      assert.equal(email.gmailLabelStatus, "DISABLED");
      // Concurrent syncs for one email: one runs, the other is skipped.
      await m.prisma.gmailConnection.update({
        where: { userId: ctx.userId },
        data: { labelsEnabled: true },
      });
      const results = await Promise.all([
        m.labels.syncEmailLabel(ctx.userId, email.id),
        m.labels.syncEmailLabel(ctx.userId, email.id),
      ]);
      assert(
        results.includes("LOCKED") ||
          results.every((r: string) => r === "APPLIED"),
      );
      assert.deepEqual(labelsOn(ctx.fake), [
        "INBOX",
        "MailShield/High Risk",
        "Work",
      ]);
      assertMetadataOnly(ctx.fake.seen);
    } finally {
      await cleanup(m, ctx);
    }
  },
);

/* ---------- Final review (PR #9): concurrency, opt-out, disconnect, policy ---------- */

/** A finished Deep Check with one reputation result for the email. */
async function seedDeepCheck(
  m: any,
  userId: string,
  emailId: string,
  options: {
    source?: string;
    simulated?: boolean;
    runSimulated?: boolean;
  } = {},
) {
  const run = await m.prisma.playbookRun.create({
    data: {
      userId,
      storedEmailId: emailId,
      playbookId: "phishing-analysis",
      playbookVersion: "1.2.0",
      status: "COMPLETED",
      verdict: "MALICIOUS_PHISHING",
      trigger: "USER",
      completedAt: new Date(),
      simulated: options.runSimulated ?? false,
      stages: {
        create: [
          {
            stageId: "attachment_analysis",
            ordinal: 5,
            maxAttempts: 3,
            status: "COMPLETED",
          },
        ],
      },
    },
    include: { stages: true },
  });
  await m.prisma.playbookEvidence.create({
    data: {
      runId: run.id,
      stageRunId: run.stages[0].id,
      stageId: "attachment_analysis",
      actionId: "hash_reputation",
      kind: "filerep",
      dedupKey: `filerep:${"b".repeat(64)}`,
      value: "MALICIOUS",
      observation: "MALICIOUS",
      source: options.source ?? "virustotal",
      detail: { simulated: options.simulated ?? false },
    },
  });
  return run;
}

/** Fake-Gmail hook that runs `work` once, on the first matching request. */
function onceOn(match: (seen: any) => boolean) {
  const hook: { work: null | (() => Promise<void>); fired: boolean } = {
    work: null,
    fired: false,
  };
  return {
    hook,
    onRequest: async (seen: any) => {
      if (!hook.fired && hook.work && match(seen)) {
        hook.fired = true;
        await hook.work();
      }
    },
  };
}
const isLabelRead = (seen: any) =>
  seen.method === "GET" &&
  seen.path.endsWith("/messages/msg-1") &&
  seen.query.format?.[0] === "minimal";
const isModify = (seen: any) => seen.path.endsWith("/modify");

test(
  "a Deep Check finishing while a Basic label sync is in flight is never overwritten",
  { skip: skipReason },
  async () => {
    const m = await load();
    for (const moment of [isLabelRead, isModify]) {
      const trigger = onceOn(moment);
      const ctx = await setup(m, {
        labelOptions: { onRequest: trigger.onRequest },
      });
      try {
        // The Deep Check completes (and queues its label) in the middle of
        // the Basic label sync: before the Gmail write, or right after it.
        trigger.hook.work = async () => {
          const email = await m.prisma.storedEmail.findFirst({
            where: { userId: ctx.userId },
          });
          await seedDeepCheck(m, ctx.userId, email.id);
          await m.labels.markLabelPending(email.id);
          // The Deep Check's own label sync finds the email locked.
          assert.equal(
            await m.labels.syncEmailLabel(ctx.userId, email.id),
            "LOCKED",
          );
        };
        await m.monitor.processMailbox(ctx.userId, "PUSH");
        assert(trigger.hook.fired);
        const email = await m.prisma.storedEmail.findFirst({
          where: { userId: ctx.userId },
        });
        // The in-flight sync noticed the newer decision and applied it.
        assert.deepEqual(labelsOn(ctx.fake), [
          "INBOX",
          "MailShield/Deep Checked",
          "MailShield/Malicious",
          "Work",
        ]);
        assert.equal(email.gmailLabelStatus, "APPLIED");
        assert.equal(email.gmailLabelBasis, "DEEP_CHECK");
        assert.deepEqual(email.gmailLabelKeys, ["MALICIOUS", "DEEP_CHECKED"]);
        assertMetadataOnly(ctx.fake.seen);
      } finally {
        await cleanup(m, ctx);
      }
    }
  },
);

test(
  "a stale sync cannot mark a newer assessment as applied (generation fence)",
  { skip: skipReason },
  async () => {
    const m = await load();
    const ctx = await setup(m);
    try {
      await m.monitor.processMailbox(ctx.userId, "PUSH");
      const email = await m.prisma.storedEmail.findFirst({
        where: { userId: ctx.userId },
      });
      // Every pass sees a newer assessment: after three passes the email is
      // left PENDING for the next sync instead of being marked applied.
      let bumps = 0;
      {
        const original = m.prisma.storedEmail.findFirst.bind(
          m.prisma.storedEmail,
        );
        m.prisma.storedEmail.findFirst = async (args: any) => {
          const row = await original(args);
          if (args?.where?.id === email.id && args?.include?.basicAssessments) {
            bumps++;
            await m.labels.markLabelPending(email.id);
          }
          return row;
        };
        try {
          const status = await m.labels.syncEmailLabel(ctx.userId, email.id);
          assert.equal(status, "PENDING");
        } finally {
          m.prisma.storedEmail.findFirst = original;
        }
      }
      assert.equal(bumps, 3);
      const row = await m.prisma.storedEmail.findUnique({
        where: { id: email.id },
      });
      assert.equal(row.gmailLabelStatus, "PENDING");
      assert.equal(row.gmailLabelLockUntil, null, "lock released");
      // The next sync applies it.
      assert.equal(
        await m.labels.syncEmailLabel(ctx.userId, email.id),
        "APPLIED",
      );
    } finally {
      await cleanup(m, ctx);
    }
  },
);

test(
  "opting out or disconnecting during a sync stops the Gmail write and later queued updates",
  { skip: skipReason },
  async () => {
    const m = await load();
    const { disconnectedCredentialState } = await (
      await loadServerModules()
    ).load("lib/data-controls.ts");
    for (const action of ["opt-out", "disconnect"] as const) {
      const trigger = onceOn(isLabelRead);
      const ctx = await setup(m, {
        labelOptions: { onRequest: trigger.onRequest },
      });
      try {
        trigger.hook.work = async () => {
          await m.prisma.gmailConnection.update({
            where: { userId: ctx.userId },
            data:
              action === "opt-out"
                ? { labelsEnabled: false }
                : disconnectedCredentialState(),
          });
        };
        await m.monitor.processMailbox(ctx.userId, "PUSH");
        assert(trigger.hook.fired, action);
        assert.equal(
          ctx.fake.seen.filter(isModify).length,
          0,
          `${action}: no label written`,
        );
        assert.deepEqual(labelsOn(ctx.fake), ["INBOX", "Work"]);
        const email = await m.prisma.storedEmail.findFirst({
          where: { userId: ctx.userId },
        });
        assert.equal(
          email.gmailLabelStatus,
          action === "opt-out" ? "DISABLED" : "RECONNECT_REQUIRED",
        );
        // Queued updates (a new assessment, retries, maintenance) do nothing.
        const before = ctx.fake.seen.length;
        await m.labels.markLabelPending(email.id);
        await m.labels.syncPendingLabels(ctx.userId);
        await m.labels.syncEmailLabel(ctx.userId, email.id);
        assert.equal(ctx.fake.seen.length, before, `${action}: no Gmail call`);
        if (action === "disconnect") {
          const connection = await m.prisma.gmailConnection.findUnique({
            where: { userId: ctx.userId },
          });
          assert.equal(connection.labelsEnabled, false, "consent ends");
          assert.deepEqual(connection.mailshieldLabelIds, {});
        }
      } finally {
        await cleanup(m, ctx);
      }
    }
  },
);

test(
  "evidence from a simulated run or a mock source never gives the Malicious label",
  { skip: skipReason },
  async () => {
    const m = await load();
    for (const variant of [
      { runSimulated: true },
      { source: "mock.virustotal" },
      { simulated: true },
    ]) {
      const ctx = await setup(m);
      try {
        await m.monitor.processMailbox(ctx.userId, "PUSH");
        const email = await m.prisma.storedEmail.findFirst({
          where: { userId: ctx.userId },
        });
        await seedDeepCheck(m, ctx.userId, email.id, variant);
        await m.labels.markLabelPending(email.id);
        assert.equal(
          await m.labels.syncEmailLabel(ctx.userId, email.id),
          "APPLIED",
        );
        const row = await m.prisma.storedEmail.findUnique({
          where: { id: email.id },
        });
        assert(
          !row.gmailLabelKeys.includes("MALICIOUS"),
          JSON.stringify(variant),
        );
        assert(row.gmailLabelKeys.includes("DEEP_CHECKED"));
      } finally {
        await cleanup(m, ctx);
      }
    }
  },
);

test(
  "label removal respects the per-email lock and stops if labels are turned back on",
  { skip: skipReason },
  async () => {
    const m = await load();
    const ctx = await setup(m);
    try {
      await m.monitor.processMailbox(ctx.userId, "PUSH");
      const email = await m.prisma.storedEmail.findFirst({
        where: { userId: ctx.userId },
      });
      await m.prisma.gmailConnection.update({
        where: { userId: ctx.userId },
        data: { labelsEnabled: false },
      });
      // A sync holds the lock: removal skips the email for now.
      await m.prisma.storedEmail.update({
        where: { id: email.id },
        data: { gmailLabelLockUntil: new Date(Date.now() + 60_000) },
      });
      assert.equal(
        (await m.labels.removeMailShieldLabels(ctx.userId)).removed,
        0,
      );
      assert(labelsOn(ctx.fake).includes("MailShield/High Risk"));
      await m.prisma.storedEmail.update({
        where: { id: email.id },
        data: { gmailLabelLockUntil: null },
      });
      // Turned back on before removal ran: nothing is removed.
      await m.prisma.gmailConnection.update({
        where: { userId: ctx.userId },
        data: { labelsEnabled: true },
      });
      assert.equal(
        (await m.labels.removeMailShieldLabels(ctx.userId)).removed,
        0,
      );
      assert(labelsOn(ctx.fake).includes("MailShield/High Risk"));
      await m.prisma.gmailConnection.update({
        where: { userId: ctx.userId },
        data: { labelsEnabled: false },
      });
      assert.equal(
        (await m.labels.removeMailShieldLabels(ctx.userId)).removed,
        1,
      );
      assert.deepEqual(labelsOn(ctx.fake), ["INBOX", "Work"]);
      assertMetadataOnly(ctx.fake.seen);
    } finally {
      await cleanup(m, ctx);
    }
  },
);

/* ---------- Phase 6.4 review: early verdict and Deep Check state ---------- */

test(
  "a Deep Check in progress or stopped before its verdict never gives 'Deep Checked'; a published verdict does",
  { skip: skipReason },
  async () => {
    const m = await load();
    const ctx = await setup(m);
    try {
      await m.monitor.processMailbox(ctx.userId, "PUSH");
      const email = await m.prisma.storedEmail.findFirst({
        where: { userId: ctx.userId },
      });
      // The Behavioral AI finished (content analyzed) ...
      await m.prisma.analysisReport.create({
        data: {
          storedEmailId: email.id,
          userId: ctx.userId,
          version: 1,
          classification: "PHISHING",
          aiScore: 90,
          deterministicContribution: 10,
          finalScore: 95,
          severity: "HIGH",
          confidence: "HIGH",
          overview: "Synthetic test report.",
          interpretations: [],
          suspiciousLocations: [],
          attackMethod: "credential phishing",
          recommendedActions: [],
          limitations: [],
          checkVersion: "test",
          promptVersion: "test",
          scoringVersion: "test",
          modelIdentifier: "test/none",
        },
      });
      // ... but the Playbook investigation is still running, without a verdict.
      const run = await seedDeepCheck(m, ctx.userId, email.id);
      const set = (data: Record<string, unknown>) =>
        m.prisma.playbookRun.update({ where: { id: run.id }, data });
      const labelled = async () => {
        await m.labels.markLabelPending(email.id);
        assert.equal(
          await m.labels.syncEmailLabel(ctx.userId, email.id),
          "APPLIED",
        );
        return m.prisma.storedEmail.findUnique({ where: { id: email.id } });
      };
      await set({
        status: "RUNNING",
        activeKey: email.id,
        verdict: null,
        verdictAt: null,
        completedAt: null,
      });
      let row = await labelled();
      assert.deepEqual(row.gmailLabelKeys, ["HIGH_RISK"], "in progress");
      assert.equal(row.gmailLabelBasis, "BASIC");

      // Failed before its verdict: still only the preliminary Basic label.
      await set({ status: "FAILED", activeKey: null, verdict: "INCOMPLETE" });
      row = await labelled();
      assert.deepEqual(row.gmailLabelKeys, ["HIGH_RISK"], "failed pre-verdict");
      assert.equal(row.gmailLabelBasis, "BASIC");

      // Verdict published, documentation still running: Deep Checked.
      await set({
        status: "RUNNING",
        activeKey: email.id,
        verdict: "MALICIOUS_PHISHING",
        verdictAt: new Date(),
      });
      row = await labelled();
      assert(row.gmailLabelKeys.includes("DEEP_CHECKED"), "verdict ready");
      assert.equal(row.gmailLabelBasis, "DEEP_CHECK");

      // Documentation failed after the verdict: the verdict stands.
      await set({ status: "FAILED", activeKey: null });
      row = await labelled();
      assert(row.gmailLabelKeys.includes("DEEP_CHECKED"), "report failed");
      assertMetadataOnly(ctx.fake.seen);
    } finally {
      await cleanup(m, ctx);
    }
  },
);
