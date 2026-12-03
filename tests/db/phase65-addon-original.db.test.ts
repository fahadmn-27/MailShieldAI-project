import test, { before } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import dns from "node:dns";
import {
  asDeepCheck,
  loadServerModules,
  skipReason,
  uniqueId,
} from "./helpers";
import {
  TEST_ARC_KEY_NAME,
  TEST_ARC_KEY_RECORD,
  sealAsGmail,
} from "../fixtures/gmail-arc";

/*
 * Phase 6.5 (F01-F03 and diagnostics), end to end on the database:
 * - Full Mode: the investigation uses the add-on's stored encrypted original
 *   (preserve_original, independent SPF/DKIM/DMARC verification, static
 *   analysis of both PoC E2 attachments with their PoC hashes).
 * - Reduced Mode: RAW_NOT_STORED, and nothing is claimed as verified.
 * - Add-on emails never fall back to the legacy Gmail connection.
 * - Ownership and Deep Check authorization still guard the original.
 * - Website EML uploads gain the same local checks; without a verified
 *   receiver seal their SPF is UNKNOWN (DKIM is still verified).
 * - Basic Analysis never runs for add-on emails, and makes no SPF query for
 *   uploads.
 * - Diagnostics log only scope names and Gmail request types.
 * DNS answers come from a stub (the test environment has no resolver).
 */

const POC = new URL("../../poc-files/", import.meta.url);
const NOTE_SHA =
  "10302efa9da0bcea9490ba0bf4e0dc5c26d4f6a1a37df2e8cfd19d7a8885b5ed";
const DATA_SHA =
  "da85115023e75478b7de53b0f2ac5393bdf40b282a03b51afb10fa024fdebfeb";
const fileOr = (name: string, fallback: Buffer) => {
  try {
    return readFileSync(new URL(name, POC));
  } catch {
    return fallback;
  }
};
// The PoC files (git-ignored) when present; otherwise the same synthetic
// content regenerated (only the hashes below then need the real files).
const NOTE = fileOr("poc-note.txt", Buffer.from("synthetic note"));
const DATA = fileOr("poc-data-1mb.dat", Buffer.alloc(1024, 7));
const havePocFiles = NOTE.length === 86 && DATA.length === 1_048_576;

const b64 = (bytes: Buffer) =>
  bytes.toString("base64").replace(/.{76}/g, "$&\r\n");
const E2_UNSEALED = Buffer.from(
  [
    "Received: by 2002:a05:7300:5b8c:b0:1a2:3b4c:5d6e with SMTP id x; Tue, 1 Dec 2026 13:10:01 -0800 (PST)",
    "Received: from mail-sor-f41.google.com (mail-sor-f41.google.com. [209.85.220.41])",
    "        by mx.google.com with SMTPS id y for <t@gmail.com>; Tue, 01 Dec 2026 13:10:00 -0800 (PST)",
    "Authentication-Results: mx.google.com; spf=pass smtp.mailfrom=s@gmail.com; dmarc=pass header.from=gmail.com",
    "Return-Path: <s@gmail.com>",
    "From: Sender <s@gmail.com>",
    "To: t@gmail.com",
    "Subject: POC E2 attachments",
    "Date: Tue, 01 Dec 2026 13:10:00 -0800",
    "Message-ID: <e2-poc@mail.gmail.com>",
    "MIME-Version: 1.0",
    'Content-Type: multipart/mixed; boundary="b1"',
    "",
    "--b1",
    "Content-Type: text/plain; charset=UTF-8",
    "",
    "Synthetic test message two, with attachments.",
    "--b1",
    'Content-Type: text/plain; name="poc-note.txt"',
    'Content-Disposition: attachment; filename="poc-note.txt"',
    "Content-Transfer-Encoding: base64",
    "",
    b64(NOTE),
    "--b1",
    'Content-Type: application/octet-stream; name="poc-data-1mb.dat"',
    'Content-Disposition: attachment; filename="poc-data-1mb.dat"',
    "Content-Transfer-Encoding: base64",
    "",
    b64(DATA),
    "--b1--",
    "",
  ].join("\r\n"),
);
/** E2 as Gmail delivers it: sealed by google.com (synthetic test key). */
let E2: Buffer;
before(async () => {
  E2 = await sealAsGmail(E2_UNSEALED, {
    ip: "209.85.220.41",
    mailFrom: "s@gmail.com",
  });
});
const FULL = {
  id: "m",
  payload: {
    mimeType: "text/plain",
    headers: [
      { name: "From", value: "Sender <s@gmail.com>" },
      { name: "Subject", value: "Reduced" },
      { name: "Date", value: "Tue, 01 Dec 2026 13:11:00 +0000" },
    ],
    body: { data: Buffer.from("Synthetic reduced.").toString("base64url") },
  },
};

/**
 * Stub DNS for the system resolver: gmail.com SPF and DMARC. Patched on the
 * Resolver class, which the production check instantiates per run (so its
 * queries can be cancelled at the deadline).
 */
function stubDns() {
  const proto = dns.promises.Resolver.prototype as { resolve: unknown };
  const original = proto.resolve;
  const queries: string[] = [];
  proto.resolve = async (name: string, rrtype: string) => {
    queries.push(`${rrtype} ${name}`);
    if (rrtype === "A" && name === "example.com") return ["93.184.215.14"];
    if (name === TEST_ARC_KEY_NAME) return TEST_ARC_KEY_RECORD;
    if (rrtype === "TXT" && name === "gmail.com")
      return [["v=spf1 ip4:209.85.128.0/17 ~all"]];
    if (rrtype === "TXT" && name === "_dmarc.gmail.com")
      return [["v=DMARC1; p=none"]];
    throw Object.assign(new Error("ENOTFOUND"), { code: "ENOTFOUND" });
  };
  return {
    queries,
    restore: () => (proto.resolve = original),
  };
}

/** Records every outbound HTTP request; only Gmail is answered. */
function stubFetch(mode: "RAW" | "PARSED") {
  const original = globalThis.fetch;
  const requests: string[] = [];
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = new URL(String(input instanceof Request ? input.url : input));
    requests.push(url.host);
    if (url.host !== "gmail.googleapis.com")
      throw new Error(`blocked in test: ${url.host}`);
    const format = url.searchParams.get("format");
    const body =
      format === "metadata"
        ? {
            id: "m",
            sizeEstimate: mode === "RAW" ? E2.length : 30_000_000,
          }
        : format === "raw"
          ? { id: "m", raw: E2.toString("base64url") }
          : FULL;
    return new Response(JSON.stringify(body), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  }) as typeof fetch;
  return { requests, restore: () => (globalThis.fetch = original) };
}

/** Captures console output (diagnostics are console.info). */
function captureLogs() {
  const lines: string[] = [];
  const saved = { info: console.info, error: console.error };
  console.info = (...args: unknown[]) => lines.push(JSON.stringify(args));
  console.error = (...args: unknown[]) => lines.push(JSON.stringify(args));
  return {
    lines,
    restore: () => Object.assign(console, saved),
  };
}

async function setup() {
  process.env.PLAYBOOK_ENABLED = "true";
  process.env.APP_URL ||= "http://localhost:3000";
  const { load } = await loadServerModules();
  return {
    prisma: (await load("lib/db.ts")).prisma,
    link: await load("lib/addon/link.ts"),
    service: await load("lib/addon/service.ts"),
    raw: await load("lib/raw-message.ts"),
    deep: await load("lib/deep-check/service.ts"),
    orchestrator: await load("lib/playbook/orchestrator.ts"),
    eml: await load("lib/eml.ts"),
  };
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function linkedUser(prisma: any, link: any) {
  const sub = uniqueId("sub");
  const userId = uniqueId("addonorig");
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

// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function runOf(prisma: any, userId: string) {
  const run = await prisma.playbookRun.findFirstOrThrow({
    where: { userId },
    include: { stages: true, evidence: true },
  });
  const actions = Object.fromEntries(
    run.stages.flatMap((stage: { actions: unknown }) =>
      (
        stage.actions as {
          actionId: string;
          outcome: string;
          reason?: string;
          summary: string;
        }[]
      ).map((item) => [item.actionId, item]),
    ),
  );
  const risk = await prisma.riskAssessment.findFirst({
    where: { userId },
    orderBy: { createdAt: "desc" },
  });
  return { run, actions, risk };
}

test(
  "Full Mode: the investigation uses the add-on's stored original (F01-F03)",
  { skip: skipReason },
  async () => {
    const { prisma, link, service } = await setup();
    const { userId, user } = await linkedUser(prisma, link);
    const net = stubFetch("RAW");
    const resolver = stubDns();
    const logs = captureLogs();
    const messageId = uniqueId("e2");
    const work: Array<() => Promise<unknown>> = [];
    try {
      const card = await service.handleStart(
        {
          authorizationEventObject: { userOAuthToken: "ya29.secret-token" },
          gmail: { messageId, accessToken: "message-secret-token" },
        },
        user,
        (job: () => Promise<unknown>) => work.push(job),
      );
      assert.match(JSON.stringify(card), /the original message/);
      await Promise.all(work.map((job) => job()));
    } finally {
      logs.restore();
      resolver.restore();
      net.restore();
    }
    assert.deepEqual(
      [...new Set(net.requests)],
      ["gmail.googleapis.com"],
      "no HTTP request except the consented Gmail fetch",
    );
    const { run, actions, risk } = await runOf(prisma, userId);
    assert.equal(run.engine, "LOCAL_COLLECTORS");
    assert.equal(actions.preserve_original.outcome, "PERFORMED");
    assert.match(actions.preserve_original.summary, /GMAIL_ADDON/);
    assert.equal(actions.verify_authentication.outcome, "PERFORMED");
    assert.match(
      actions.verify_authentication.summary,
      /SPF PASS, DKIM NONE, DMARC PASS/,
    );
    assert.equal(actions.static_analysis.outcome, "PERFORMED");
    const kinds = (kind: string) =>
      run.evidence.filter((item: { kind: string }) => item.kind === kind);
    assert.equal(kinds("message_hash").length, 1);
    assert.equal(kinds("static_scan").length, 2);
    if (havePocFiles)
      assert.deepEqual(
        kinds("file_hash")
          .map((item: { value: string }) => item.value)
          .sort(),
        [DATA_SHA, NOTE_SHA].sort(),
        "attachment hashes match the PoC reference values",
      );
    // VERIFIED (DNS) and OBSERVED (receiver-reported) stay separate.
    assert.deepEqual(
      kinds("verified_auth_result")
        .map((item: { dedupKey: string; source: string }) => [
          item.dedupKey,
          item.source,
        ])
        .sort(),
      [
        ["authverify:dkim", "dns"],
        ["authverify:dmarc", "dns"],
        ["authverify:spf", "dns"],
      ],
    );
    assert.ok(
      kinds("receiver_auth_result").every(
        (item: { observation: string; source: string }) =>
          item.source === "local.header_parser",
      ),
    );
    // DNS queries: the resolver check and the sender's records only.
    assert.ok(
      resolver.queries.every((query) =>
        /^(A example\.com|TXT gmail\.com|TXT _dmarc\.gmail\.com|TXT [a-z0-9._-]+)$/.test(
          query,
        ),
      ),
      resolver.queries.join(", "),
    );
    // Completeness (formula unchanged): 100 - 20 (no AI report)
    // - 4 missing security checks x 8 = 48, still MINIMAL.
    assert.equal(risk.completeness, 48);
    assert.equal(risk.completenessLevel, "MINIMAL");
    // Diagnostics: Gmail request types only; no token, message ID or address.
    const text = logs.lines.join("\n");
    assert.match(text, /"format":"metadata","status":200/);
    assert.match(text, /"format":"raw","status":200/);
    for (const secret of [
      "ya29.secret-token",
      "message-secret-token",
      messageId,
      "s@gmail.com",
      "Synthetic test message",
    ])
      assert.ok(!text.includes(secret), `log contains ${secret}`);
  },
);

test(
  "Reduced Mode: RAW_NOT_STORED, nothing claimed as verified or scanned",
  { skip: skipReason },
  async () => {
    const { prisma, link, service } = await setup();
    const { userId, user } = await linkedUser(prisma, link);
    const net = stubFetch("PARSED");
    const resolver = stubDns();
    const work: Array<() => Promise<unknown>> = [];
    try {
      await service.handleStart(
        {
          authorizationEventObject: { userOAuthToken: "ya29.t" },
          gmail: { messageId: uniqueId("e3"), accessToken: "t" },
        },
        user,
        (job: () => Promise<unknown>) => work.push(job),
      );
      await Promise.all(work.map((job) => job()));
    } finally {
      resolver.restore();
      net.restore();
    }
    const { run, actions } = await runOf(prisma, userId);
    assert.equal(actions.preserve_original.reason, "INPUT_UNAVAILABLE");
    assert.match(actions.preserve_original.summary, /RAW_NOT_STORED/);
    assert.equal(actions.verify_authentication.reason, "INPUT_UNAVAILABLE");
    assert.equal(
      run.evidence.filter(
        (item: { kind: string }) =>
          item.kind === "verified_auth_result" || item.kind === "static_scan",
      ).length,
      0,
    );
    assert.equal(
      resolver.queries.length,
      0,
      "no DNS query without the original",
    );
  },
);

test(
  "add-on emails never fall back to the legacy Gmail connection; ownership is enforced",
  { skip: skipReason },
  async () => {
    const { prisma, raw } = await setup();
    const owner = uniqueId("owner");
    const other = uniqueId("other");
    await prisma.user.createMany({
      data: [
        { id: owner, email: `${owner}@example.test` },
        { id: other, email: `${other}@example.test` },
      ],
    });
    // A CONNECTED legacy mailbox exists for the owner.
    const connection = await prisma.gmailConnection.create({
      data: {
        userId: owner,
        mailboxEmail: `${owner}@gmail.example`,
        accessTokenEncrypted: "not-a-real-token",
        status: "CONNECTED",
      },
    });
    // Reduced add-on email (no stored original), even linked to that mailbox.
    const email = await prisma.storedEmail.create({
      data: {
        userId: owner,
        source: "GMAIL_ADDON",
        gmailMessageId: uniqueId("legacy"),
        gmailConnectionId: connection.id,
        recipients: [],
        selectedHeaders: {},
        expiresAt: new Date(Date.now() + 86_400_000),
      },
    });
    const net = stubFetch("RAW");
    try {
      const result = await asDeepCheck(owner, email.id, () =>
        raw.loadRawMessage(owner, email.id),
      );
      assert.deepEqual(result, { available: false, reason: "RAW_NOT_STORED" });
      assert.equal(net.requests.length, 0, "no Gmail API request");
      // Outside a Deep Check, or for another user, the original is refused.
      await assert.rejects(() => raw.loadRawMessage(owner, email.id));
      await assert.rejects(() =>
        asDeepCheck(other, email.id, () => raw.loadRawMessage(other, email.id)),
      );
    } finally {
      net.restore();
    }
  },
);

test(
  "website EML upload: same local checks, unchanged authorization",
  { skip: skipReason },
  async () => {
    const { prisma, eml, deep, orchestrator } = await setup();
    const userId = uniqueId("emlweb");
    await prisma.user.create({
      data: { id: userId, email: `${userId}@example.test` },
    });
    const email = await eml.storeEmlUpload(
      userId,
      // An arbitrary upload: the same message without Gmail's seal.
      new File([E2_UNSEALED], "website-upload.eml"),
    );
    const resolver = stubDns();
    try {
      let driving: Promise<unknown> | null = null;
      await deep.startDeepCheck(userId, email.id, {
        allowUrlSubmission: false,
        allowFileUpload: false,
        behavioral: true,
        playbook: true,
        onPlaybookStarted: (runId: string) => {
          driving = orchestrator.drivePlaybookRun(runId, Date.now() + 285_000);
        },
      });
      if (driving) await driving;
    } finally {
      resolver.restore();
    }
    const { actions } = await runOf(prisma, userId);
    assert.match(actions.preserve_original.summary, /EML_UPLOAD/);
    // No verified receiver seal: SPF UNKNOWN, an incomplete check (input gap).
    assert.equal(actions.verify_authentication.outcome, "NOT_PERFORMED");
    assert.equal(actions.verify_authentication.reason, "INPUT_UNAVAILABLE");
    assert.match(
      actions.verify_authentication.summary,
      /SPF UNKNOWN, DKIM NONE, DMARC UNKNOWN.*SPF \(NO_TRUSTED_ARC_SEAL\)/,
    );
    assert.equal(actions.static_analysis.outcome, "PERFORMED");
    const authorization = await prisma.deepCheckAuthorization.findFirstOrThrow({
      where: { userId },
    });
    assert.equal(authorization.origin, "WEB", "website consent unchanged");
  },
);

test(
  "Basic Analysis never runs for Gmail Add-on emails (automatic, batch or single)",
  { skip: skipReason },
  async () => {
    const { prisma, eml } = await setup();
    const basic = await (
      await loadServerModules()
    ).load("lib/basic/service.ts");
    const userId = uniqueId("basicaddon");
    await prisma.user.create({
      data: {
        id: userId,
        email: `${userId}@example.test`,
        threatIntelLookupsEnabled: true,
      },
    });
    const email = await eml.storeEmlUpload(
      userId,
      new File([E2_UNSEALED], "addon.eml"),
    );
    await prisma.storedEmail.update({
      where: { id: email.id },
      data: { source: "GMAIL_ADDON" },
    });
    const calls: string[] = [];
    const backend = {
      lookupIp: async () => (calls.push("ip"), { status: "OK" }),
      lookupDomain: async () => (calls.push("domain"), { status: "OK" }),
      verifySpf: async () => (calls.push("spf"), "PASS"),
    };
    assert.deepEqual(await basic.runBasicBatch(userId, undefined, backend), {
      completed: 0,
      failed: 0,
      skipped: 0,
    });
    const explicit = await basic.runBasicBatch(userId, [email.id], backend);
    assert.deepEqual(explicit, { completed: 0, failed: 0, skipped: 1 });
    await assert.rejects(
      basic.runBasicAnalysis(userId, email.id, backend),
      /EMAIL_NOT_FOUND/,
    );
    assert.equal(await basic.basicBacklog(userId), 0);
    assert.equal(
      await prisma.basicAssessment.count({
        where: { storedEmailId: email.id },
      }),
      0,
    );
    assert.deepEqual(calls, [], "no lookup of any kind");
  },
);

test(
  "Basic Analysis of an upload: SPF is UNKNOWN (no trusted SMTP context) and no SPF query is made",
  { skip: skipReason },
  async () => {
    const { prisma, eml } = await setup();
    const basic = await (
      await loadServerModules()
    ).load("lib/basic/service.ts");
    const userId = uniqueId("basicupload");
    await prisma.user.create({
      data: {
        id: userId,
        email: `${userId}@example.test`,
        threatIntelLookupsEnabled: true,
      },
    });
    const email = await eml.storeEmlUpload(
      userId,
      new File([new Uint8Array(E2)], "upload.eml"),
    );
    let spfCalls = 0;
    const backend = {
      lookupIp: async () => ({ status: "OK", data: { verdict: "UNKNOWN" } }),
      lookupDomain: async () => ({
        status: "OK",
        data: { verdict: "UNKNOWN" },
      }),
      verifySpf: async () => (spfCalls++, "PASS"),
    };
    const { result } = await basic.runBasicAnalysis(userId, email.id, backend);
    assert.equal(spfCalls, 0);
    const spf = (
      result.lookups as { kind: string; status: string; reason?: string }[]
    ).find((item) => item.kind === "SPF");
    assert.deepEqual(
      [spf?.status, spf?.reason],
      ["UNKNOWN", "UNTRUSTED_SMTP_CONTEXT"],
    );
  },
);
