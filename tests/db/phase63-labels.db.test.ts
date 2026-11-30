import test from "node:test";
import assert from "node:assert/strict";
import { loadServerModules, skipReason, uniqueId } from "./helpers";
import { PHISHING_HEADERS, assertMetadataOnly, fakeGmail } from "./fake-gmail";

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
