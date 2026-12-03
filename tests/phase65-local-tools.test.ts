import test, { before } from "node:test";
import assert from "node:assert/strict";
import { captureHeaders } from "../lib/headers-core";
import {
  TEST_ARC_KEY_NAME,
  TEST_ARC_KEY_RECORD,
  sealAs,
  sealAsGmail,
} from "./fixtures/gmail-arc";
import { PHISHING_PLAYBOOK } from "../lib/playbook/definition";
import { smtpContext } from "../lib/playbook/header-core";
import { connectingIp } from "../lib/basic/engine";
import { createLiveBackend } from "../lib/playbook/integrations/live-backend";
import { integrationConfig } from "../lib/playbook/integrations/config";
import {
  STAGE_EXECUTORS,
  type InvestigationContext,
} from "../lib/playbook/stages";
import {
  checkEmailAuthentication,
  type DnsResolver,
} from "../lib/playbook/integrations/email-auth";
import { presentRun } from "../lib/investigation/view";

/*
 * Phase 6.5 (F02, F03, F04, F08): independent authentication verification
 * and static attachment analysis in the local (no AI) Playbook path, and the
 * investigation view describing what actually ran.
 */

// The header order Gmail delivers: its own internal hop first ("by" only,
// IPv6), then the hop its MX wrote for the connecting server, then an older
// hop the sender could have forged.
const GMAIL_HEADERS = [
  [
    "Received",
    "by 2002:a05:7300:5b8c:b0:1a2:3b4c:5d6e with SMTP id x; Tue, 1 Dec 2026 13:10:01 -0800 (PST)",
  ],
  [
    "Received",
    "from mail-sor-f41.google.com (mail-sor-f41.google.com. [209.85.220.41]) by mx.google.com with SMTPS id y for <to@gmail.com>; Tue, 01 Dec 2026 13:10:00 -0800 (PST)",
  ],
  [
    "Received",
    "from forged.example (forged.example [8.8.8.8]) by relay.example; Tue, 01 Dec 2026 13:09:00 -0800",
  ],
  [
    "Authentication-Results",
    "mx.google.com; spf=pass smtp.mailfrom=s@gmail.com; dkim=pass header.i=@gmail.com; dmarc=pass header.from=gmail.com",
  ],
  ["Return-Path", "<s@gmail.com>"],
  ["From", "S <s@gmail.com>"],
  ["To", "t@gmail.com"],
  ["Subject", "Synthetic"],
  ["Date", "Tue, 01 Dec 2026 13:10:00 -0800"],
  ["Message-ID", "<x@mail.gmail.com>"],
] as const;
const message = (fields: readonly (readonly [string, string])[]) =>
  Buffer.from(
    `${fields.map(([name, value]) => `${name}: ${value}`).join("\r\n")}\r\n\r\nSynthetic body.\r\n`,
  );
/** Unsealed: the same header text, without Gmail's ARC seal. */
const UNSEALED = message(GMAIL_HEADERS);
/** As delivered by Gmail: sealed by google.com (test key). */
let RAW: Buffer;
before(async () => {
  RAW = await sealAsGmail(UNSEALED, {
    ip: "209.85.220.41",
    mailFrom: "s@gmail.com",
  });
});
const headers = captureHeaders(
  GMAIL_HEADERS.map(([name, value]) => ({ name, value })),
);

const dnsError = (code: string) => Object.assign(new Error(code), { code });
/** gmail.com publishes SPF for Google's range and a DMARC policy. */
const workingDns: DnsResolver = async (name, rrtype) => {
  if (rrtype === "A" && name === "example.com") return ["93.184.215.14"];
  if (rrtype === "TXT" && name === TEST_ARC_KEY_NAME)
    return TEST_ARC_KEY_RECORD;
  if (rrtype === "TXT" && name === "gmail.com")
    return [["v=spf1 ip4:209.85.128.0/17 ~all"]];
  if (rrtype === "TXT" && name === "_dmarc.gmail.com")
    return [["v=DMARC1; p=none"]];
  throw dnsError("ENOTFOUND");
};

function context(
  options: {
    raw?: Buffer | null;
    dns?: DnsResolver;
    attachments?: InvestigationContext["email"]["attachments"];
    loadAttachment?: InvestigationContext["loadAttachment"];
  } = {},
): InvestigationContext {
  const raw = options.raw === undefined ? RAW : options.raw;
  return {
    playbook: PHISHING_PLAYBOOK,
    email: {
      id: "email-1",
      source: "GMAIL_ADDON",
      sender: "S <s@gmail.com>",
      replyTo: null,
      recipients: { to: ["t@gmail.com"] },
      subject: "Synthetic",
      receivedAt: new Date("2026-12-01T21:10:00Z"),
      plainTextBody: "Synthetic body.",
      links: [],
      attachments: options.attachments ?? [],
      selectedHeaders: { messageId: "<x@mail.gmail.com>" },
      rawHeaders: headers,
    },
    loadRaw: async () =>
      raw
        ? {
            available: true,
            source: "GMAIL_ADDON",
            sha256: "a".repeat(64),
            headers,
            bytes: raw,
          }
        : { available: false, reason: "RAW_NOT_STORED" },
    loadAttachment: options.loadAttachment,
    dnsResolver: options.dns ?? workingDns,
    priorStages: [],
    findSimilarMessages: async () => [],
  };
}

const action = (
  result: Awaited<ReturnType<(typeof STAGE_EXECUTORS)[string]>>,
  id: string,
) => result.actions.find((item) => item.actionId === id)!;

const received = (...values: string[]) =>
  captureHeaders(values.map((value) => ({ name: "Received", value })));

test("SMTP context (IPv4, Gmail): the receiver's entry hop, never Gmail's internal hop or an older forged hop", () => {
  assert.deepEqual(smtpContext(headers), {
    trusted: true,
    ip: "209.85.220.41",
    helo: "mail-sor-f41.google.com",
    hopIndex: 1,
    receivedBy: "mx.google.com",
    corroborated: false,
  });
  // Shared by every path: Basic Analysis uses the same helper.
  assert.equal(connectingIp(headers), "209.85.220.41");
});

test("SMTP context (IPv6): bracketed IPv6 literal and Microsoft-style bare address", () => {
  const bracketed = smtpContext(
    received(
      "from mail.example.org (mail.example.org [IPv6:2001:4860:4864:20::2b]) by mx.example.net with ESMTPS; Tue, 1 Dec 2026 10:00:00 +0000",
    ),
  );
  assert.equal(bracketed.trusted && bracketed.ip, "2001:4860:4864:20::2b");
  const bare = smtpContext(
    received(
      "from mail.example.org (2a00:1450:4864:20::2b) by mx.example.net (10.1.2.3) with Microsoft SMTP Server; Tue, 1 Dec 2026 10:00:00 +0000",
    ),
  );
  assert.equal(bare.trusted && bare.ip, "2a00:1450:4864:20::2b");
});

test("SMTP context: the sender-chosen HELO never supplies the IP", () => {
  // HELO "[8.8.8.8]" is chosen by the sender; the receiver recorded 9.9.9.9.
  const context = smtpContext(
    received(
      "from [8.8.8.8] (unknown [9.9.9.9]) by mx.example.net with ESMTP; Tue, 1 Dec 2026 10:00:00 +0000",
    ),
  );
  assert.equal(context.trusted && context.ip, "9.9.9.9");
  assert.equal(context.trusted && context.helo, null);
  // A HELO containing a fake TCP-info comment: the receiver's comment comes last.
  const nested = smtpContext(
    received(
      "from evil (fake [8.8.8.8]) (mail.evil.example [9.9.9.9]) by mx.example.net; Tue, 1 Dec 2026 10:00:00 +0000",
    ),
  );
  assert.equal(nested.trusted && nested.ip, "9.9.9.9");
});

test("SMTP context: forged Received headers below the receiver's entry hop are never read", () => {
  // The receiver recorded no peer IP: not established, and the forged hop
  // underneath (with a convenient IP) is not used instead.
  assert.deepEqual(
    smtpContext(
      received(
        "from mail.example.org (mail.example.org) by mx.example.net; Tue, 1 Dec 2026 10:00:00 +0000",
        "from forged.example (forged.example [8.8.8.8]) by mx.example.net; Tue, 1 Dec 2026 09:00:00 +0000",
      ),
    ),
    { trusted: false, reason: "NO_CONNECTING_IP" },
  );
  // An internal private relay is skipped; the public entry hop is used.
  const internal = smtpContext(
    received(
      "from relay.internal (relay.internal [10.0.0.5]) by mx2.example.net; Tue, 1 Dec 2026 10:00:01 +0000",
      "from mail.example.org (mail.example.org [9.9.9.9]) by relay.internal; Tue, 1 Dec 2026 10:00:00 +0000",
      "from forged.example (forged.example [8.8.8.8]) by mail.example.org; Tue, 1 Dec 2026 09:00:00 +0000",
    ),
  );
  assert.equal(internal.trusted && internal.ip, "9.9.9.9");
});

test("SMTP context: missing or conflicting trusted context is not established", () => {
  assert.deepEqual(smtpContext(captureHeaders([])), {
    trusted: false,
    reason: "NO_RECEIVED_HEADERS",
  });
  assert.deepEqual(
    smtpContext(
      received("by 10.0.0.1 with SMTP; Tue, 1 Dec 2026 10:00:00 +0000"),
    ),
    { trusted: false, reason: "NO_PUBLIC_CONNECTING_IP" },
  );
  const withSpf = (clientIp: string) =>
    smtpContext(
      captureHeaders([
        {
          name: "Received-SPF",
          value: `pass (google.com: domain of s@gmail.com designates ${clientIp} as permitted sender) client-ip=${clientIp};`,
        },
        ...GMAIL_HEADERS.map(([name, value]) => ({ name, value })),
      ]),
    );
  assert.equal(
    (withSpf("209.85.220.41") as { corroborated: boolean }).corroborated,
    true,
  );
  assert.deepEqual(withSpf("203.0.113.250"), {
    trusted: false,
    reason: "SMTP_CONTEXT_CONFLICT",
  });
});

test("F02: verified results come from the original message and DNS, separate from reported ones", async () => {
  const queries: string[] = [];
  const result = await STAGE_EXECUTORS.header_analysis(
    context({
      dns: async (name, rrtype) => {
        queries.push(`${rrtype} ${name}`);
        return workingDns(name, rrtype);
      },
    }),
  );
  const verify = action(result, "verify_authentication");
  assert.equal(verify.outcome, "PERFORMED");
  assert.match(verify.summary, /SPF PASS, DKIM NONE, DMARC PASS/);
  const verified = result.evidence.filter(
    (item) => item.kind === "verified_auth_result",
  );
  assert.deepEqual(
    verified.map((item) => [
      item.dedupKey,
      item.value,
      item.observation,
      item.source,
    ]),
    [
      ["authverify:spf", "PASS", "CLEAN", "dns"],
      // No signature in the message: confirmed absence, not a pass.
      ["authverify:dkim", "VERIFIED_ABSENCE", "OBSERVED", "dns"],
      ["authverify:dmarc", "PASS", "CLEAN", "dns"],
    ],
  );
  assert.equal(
    (verified[0].detail as { details: { clientIp: string } }).details.clientIp,
    "209.85.220.41",
    "SPF used the IP that connected to Gmail's MX",
  );
  // The receiver's Authentication-Results stay OBSERVED and unverified.
  for (const item of result.evidence.filter(
    (entry) => entry.kind === "receiver_auth_result",
  )) {
    assert.equal(item.observation, "OBSERVED");
    assert.equal((item.detail as { verified: boolean }).verified, false);
  }
  // Only DNS names leave MailShield: the health check, the sender's SPF and
  // DMARC records. The message itself is never sent.
  assert.ok(queries.includes("A example.com"));
  assert.ok(queries.includes("TXT gmail.com"));
  assert.ok(queries.includes("TXT _dmarc.gmail.com"));
  assert.ok(queries.every((query) => !/Synthetic|body/i.test(query)));
});

test("F02: a resolver that answers 'not found' for everything is unavailable, never a verified absence", async () => {
  const result = await STAGE_EXECUTORS.header_analysis(
    context({
      dns: async () => {
        throw dnsError("ENOTFOUND");
      },
    }),
  );
  const verify = action(result, "verify_authentication");
  assert.equal(verify.outcome, "NOT_PERFORMED");
  assert.equal(verify.reason, "SERVICE_UNAVAILABLE");
  assert.match(verify.summary, /DNS_RESOLVER_UNAVAILABLE/);
  assert.equal(
    result.evidence.filter((item) => item.kind === "verified_auth_result")
      .length,
    0,
  );
});

test("F02: DNS server failures after a healthy check are UNKNOWN, never NONE, and not a completed check", async () => {
  const result = await STAGE_EXECUTORS.header_analysis(
    context({
      dns: async (name, rrtype) => {
        if (rrtype === "A" && name === "example.com") return ["93.184.215.14"];
        if (name === TEST_ARC_KEY_NAME) return TEST_ARC_KEY_RECORD;
        throw dnsError("ESERVFAIL");
      },
    }),
  );
  const verify = action(result, "verify_authentication");
  assert.equal(verify.outcome, "NOT_PERFORMED");
  assert.equal(verify.reason, "SERVICE_UNAVAILABLE");
  assert.match(verify.summary, /SPF \(DNS_SERVFAIL\)/);
  const values = Object.fromEntries(
    result.evidence
      .filter((item) => item.kind === "verified_auth_result")
      .map((item) => [item.dedupKey, [item.value, item.observation]]),
  );
  assert.deepEqual(values["authverify:spf"], ["UNKNOWN", "UNKNOWN"]);
  // The message carries no signature: a definite absence, no DNS needed.
  assert.deepEqual(values["authverify:dkim"], ["VERIFIED_ABSENCE", "OBSERVED"]);
  assert.deepEqual(values["authverify:dmarc"], ["UNKNOWN", "UNKNOWN"]);
});

test("F02: without a trusted SMTP context, SPF is UNKNOWN and the check is incomplete", async () => {
  const raw = await sealAsGmail(
    message(GMAIL_HEADERS.filter(([name]) => name !== "Received")),
    { ip: "209.85.220.41", mailFrom: "s@gmail.com" },
  );
  const check = await checkEmailAuthentication(raw, { resolve: workingDns });
  assert.ok(check.status === "PARTIAL");
  assert.equal(check.data.spf, "UNKNOWN");
  assert.equal(check.unknown.spf, "NO_RECEIVED_HEADERS");
  // DMARC could have passed through SPF alignment: not a definite FAIL.
  assert.notEqual(check.data.dmarc, "FAIL");
});

test("F02: a resolver that breaks during the check is not read as absence", async () => {
  let healthChecks = 0;
  const check = await checkEmailAuthentication(RAW, {
    resolve: async (name, rrtype) => {
      if (rrtype === "A" && name === "example.com" && ++healthChecks === 1)
        return ["93.184.215.14"];
      throw dnsError("ENOTFOUND");
    },
  });
  assert.equal(healthChecks, 2, "health re-checked after absences");
  assert.deepEqual(
    check.status === "UNAVAILABLE" && check.reason,
    "DNS_RESOLVER_UNAVAILABLE",
  );
});

test("F02: the sender's local part never leaves MailShield; SPF macros on it make SPF UNKNOWN, and DMARC is not passed on that SPF", async () => {
  const queries: string[] = [];
  const raw = await sealAsGmail(
    message(
      GMAIL_HEADERS.map(
        ([name, value]) =>
          [
            name,
            value
              .replace("<s@gmail.com>", "<alice.secret@macro.example>")
              .replace("S <s@gmail.com>", "A <alice.secret@macro.example>")
              .replace(/s@gmail\.com/g, "alice.secret@macro.example"),
          ] as const,
      ),
    ),
    { ip: "209.85.220.41", mailFrom: "alice.secret@macro.example" },
  );
  const check = await checkEmailAuthentication(raw, {
    resolve: async (name, rrtype) => {
      queries.push(`${rrtype} ${name}`);
      if (rrtype === "A" && name === "example.com") return ["93.184.215.14"];
      if (name === TEST_ARC_KEY_NAME) return TEST_ARC_KEY_RECORD;
      // The IP matches first, so SPF itself would pass for postmaster@.
      if (rrtype === "TXT" && name === "macro.example")
        return [
          ["v=spf1 ip4:209.85.128.0/17 exists:%{l}._spf.macro.example -all"],
        ];
      if (rrtype === "TXT" && name === "_dmarc.macro.example")
        return [["v=DMARC1; p=reject"]];
      throw dnsError("ENOTFOUND");
    },
  });
  assert.ok(check.status === "PARTIAL");
  assert.equal(check.data.spf, "UNKNOWN");
  assert.equal(check.unknown.spf, "SPF_POLICY_USES_LOCAL_PART");
  // DMARC would pass only through that SPF result: not definitive.
  assert.equal(check.data.dmarc, "UNKNOWN");
  assert.equal(check.unknown.dmarc, "NO_DEFINITIVE_ALIGNED_PASS");
  assert.ok(
    queries.every((query) => !/alice|secret/i.test(query)),
    queries.join("\n"),
  );
});

test("F02: DNS lookups triggered by message content are capped", async () => {
  const queries: string[] = [];
  const chain: DnsResolver = async (name, rrtype) => {
    queries.push(name);
    if (rrtype === "A" && name === "example.com") return ["93.184.215.14"];
    if (name === TEST_ARC_KEY_NAME) return TEST_ARC_KEY_RECORD;
    const step = name.match(/^s(\d+)\.gmail\.com$/)?.[1];
    if (rrtype === "TXT" && name === "gmail.com")
      return [["v=spf1 include:s1.gmail.com -all"]];
    if (rrtype === "TXT" && step)
      return [[`v=spf1 include:s${Number(step) + 1}.gmail.com -all`]];
    throw dnsError("ENOTFOUND");
  };
  const check = await checkEmailAuthentication(
    RAW,
    { resolve: chain },
    { queryTimeoutMs: 1_000, verifyTimeoutMs: 5_000, maxQueries: 5 },
  );
  assert.ok(check.status !== "UNAVAILABLE");
  assert.equal(check.data.spf, "UNKNOWN");
  assert.equal(check.unknown.spf, "DNS_QUERY_LIMIT");
  // At most 5 guarded queries reach the resolver (health checks aside).
  const guardedQueries = queries.filter((name) => name !== "example.com");
  assert.ok(guardedQueries.length <= 5, guardedQueries.join(","));
});

test("F02: the overall deadline cancels outstanding queries and sends no new ones", async () => {
  const sent: number[] = [];
  let cancelled = 0;
  const slow: DnsResolver = async (name, rrtype) => {
    if (rrtype === "A" && name === "example.com") return ["93.184.215.14"];
    if (name === TEST_ARC_KEY_NAME) return TEST_ARC_KEY_RECORD;
    sent.push(Date.now());
    await new Promise((resolve) => setTimeout(resolve, 60));
    const step = name.match(/^s(\d+)\.gmail\.com$/)?.[1];
    if (rrtype === "TXT" && name === "gmail.com")
      return [["v=spf1 include:s1.gmail.com -all"]];
    if (rrtype === "TXT" && step)
      return [[`v=spf1 include:s${Number(step) + 1}.gmail.com -all`]];
    throw dnsError("ENOTFOUND");
  };
  const started = Date.now();
  const check = await checkEmailAuthentication(
    RAW,
    { resolve: slow, cancel: () => cancelled++ },
    { queryTimeoutMs: 1_000, verifyTimeoutMs: 150, maxQueries: 30 },
  );
  const deadline = Date.now();
  assert.deepEqual(
    check.status === "UNAVAILABLE" && check.reason,
    "AUTH_VERIFY_TIMEOUT",
  );
  assert.ok(deadline - started < 400, `${deadline - started} ms`);
  assert.equal(cancelled, 1, "outstanding queries cancelled");
  await new Promise((resolve) => setTimeout(resolve, 400));
  assert.ok(
    sent.every((time) => time <= deadline),
    "no query is sent after the deadline",
  );
});

test("AI path: the live backend uses the same shared, seal-anchored check", async () => {
  const queries: string[] = [];
  const backend = createLiveBackend({
    config: integrationConfig({}),
    cache: { get: async () => null, set: async () => undefined },
    limiter: { take: async () => ({ ok: true }) },
    consent: { lookups: false, urlSubmission: false, fileUpload: false },
    userId: "u",
    resolver: async (name: string, rrtype: string) => {
      queries.push(`${rrtype} ${name}`);
      return workingDns(name, rrtype);
    },
  } as never);
  const result = await backend.verifyAuthentication({
    raw: RAW,
    senderDomain: "gmail.com",
  });
  assert.equal(result.status, "OK");
  assert.deepEqual(
    [result.data?.spf, result.data?.dkim, result.data?.dmarc],
    ["PASS", "NONE", "PASS"],
  );
  const details = result.data?.details as {
    clientIp: string;
    timing: string;
  };
  assert.equal(details.clientIp, "209.85.220.41");
  assert.equal(details.timing, "RETROSPECTIVE");
  // Without the verified seal the AI path reports SPF UNKNOWN too.
  const noContext = await backend.verifyAuthentication({
    raw: UNSEALED,
    senderDomain: "gmail.com",
  });
  assert.equal(noContext.data?.spf, "UNKNOWN");
});

test("F02: a DNS query that never answers times out (bounded) and is reported", async () => {
  const started = Date.now();
  const result = await STAGE_EXECUTORS.header_analysis(
    context({ dns: () => new Promise(() => undefined) }),
  );
  const elapsed = Date.now() - started;
  const verify = action(result, "verify_authentication");
  assert.equal(verify.reason, "SERVICE_UNAVAILABLE");
  assert.ok(elapsed >= 4_900 && elapsed < 7_000, `${elapsed} ms`);
});

test("F02: without the original message, verification is INPUT_UNAVAILABLE and makes no DNS query", async () => {
  let queried = false;
  const result = await STAGE_EXECUTORS.header_analysis(
    context({
      raw: null,
      dns: async () => {
        queried = true;
        return [];
      },
    }),
  );
  const verify = action(result, "verify_authentication");
  assert.equal(verify.reason, "INPUT_UNAVAILABLE");
  assert.match(verify.summary, /RAW_NOT_STORED/);
  assert.equal(queried, false);
});

test("F03: static analysis of available attachments; unavailable ones are recorded, never skipped", async () => {
  const pe = Buffer.concat([Buffer.from("MZ"), Buffer.alloc(62)]);
  const attachments = [
    {
      fileName: "invoice.pdf",
      mimeType: "application/pdf",
      sizeBytes: pe.length,
      sha256: "e".repeat(64),
      md5: null,
      gmailAttachmentId: null,
    },
    {
      fileName: "note.txt",
      mimeType: "text/plain",
      sizeBytes: 5,
      sha256: "f".repeat(64),
      md5: null,
      gmailAttachmentId: null,
    },
  ];
  const partial = await STAGE_EXECUTORS.attachment_analysis(
    context({
      attachments,
      loadAttachment: async (index) => (index === 0 ? pe : null),
    }),
  );
  const scan = action(partial, "static_analysis");
  assert.equal(scan.outcome, "NOT_PERFORMED");
  assert.equal(scan.reason, "INPUT_UNAVAILABLE");
  assert.match(scan.summary, /1 of 2 attachment/);
  const scanned = partial.evidence.find((item) => item.kind === "static_scan");
  assert.equal(scanned?.value, "pe-executable");
  assert.equal(scanned?.observation, "SUSPICIOUS");
  assert.ok(
    partial.evidence.some(
      (item) =>
        item.kind === "static_finding" &&
        item.dedupKey === `static:${"e".repeat(64)}:type_mismatch`,
    ),
  );

  const full = await STAGE_EXECUTORS.attachment_analysis(
    context({
      attachments,
      loadAttachment: async (index) =>
        index === 0 ? pe : Buffer.from("hello"),
    }),
  );
  assert.equal(action(full, "static_analysis").outcome, "PERFORMED");
  // A plain file with no indicators is an observation, never CLEAN.
  assert.equal(
    full.evidence.find(
      (item) =>
        item.kind === "static_scan" && item.dedupKey.endsWith("f".repeat(64)),
    )?.observation,
    "OBSERVED",
  );
  // Reputation services are not used: stated as not configured.
  assert.equal(action(full, "hash_reputation").reason, "NOT_CONFIGURED");

  const noRaw = await STAGE_EXECUTORS.attachment_analysis(
    context({ raw: null, attachments, loadAttachment: async () => null }),
  );
  assert.equal(action(noRaw, "static_analysis").reason, "INPUT_UNAVAILABLE");
  assert.equal(
    noRaw.evidence.filter((item) => item.kind === "static_scan").length,
    0,
  );
});

test("F04/F08: the view lists the local tools that ran and the services actually contacted", () => {
  const base = {
    id: "run",
    storedEmailId: "email",
    status: "COMPLETED_WITH_GAPS",
    verdict: "INCONCLUSIVE",
    currentOrdinal: 7,
    errorCode: null,
    engine: "LOCAL_COLLECTORS",
    agentProvider: null,
    agentModel: null,
    toolMode: "live",
    simulated: false,
    allowThreatIntelLookups: false,
    allowUrlSubmission: false,
    allowFileUpload: false,
    inputTokens: 0,
    outputTokens: 0,
    createdAt: new Date(),
    startedAt: new Date(),
    completedAt: new Date(),
  };
  const headerStage = (verifyOutcome: string, reason?: string) => ({
    stageId: "header_analysis",
    ordinal: 3,
    status: "COMPLETED_WITH_GAPS",
    actions: [
      {
        actionId: "extract_headers",
        outcome: "PERFORMED",
        tools: ["local.header_parser"],
      },
      {
        actionId: "verify_authentication",
        outcome: verifyOutcome,
        reason,
        tools: ["dns.email_authentication"],
      },
      {
        actionId: "ip_reputation",
        outcome: "NOT_PERFORMED",
        reason: "NOT_CONFIGURED",
        tools: ["ipinfo.lookup"],
      },
    ],
    evidence: [],
  });
  const withDns = presentRun({
    ...base,
    stages: [headerStage("PERFORMED")],
  });
  const stage = withDns.stages.find((item) => item.id === "header_analysis")!;
  assert.deepEqual(
    stage.toolUses.map((use) => [use.tool, use.status, use.reason]),
    [
      ["local.header_parser", "OK", null],
      ["dns.email_authentication", "OK", null],
      ["ipinfo.lookup", "UNAVAILABLE", "NOT_CONFIGURED"],
    ],
  );
  assert.deepEqual(withDns.servicesUsed, ["dns"]);
  const offline = presentRun({
    ...base,
    stages: [headerStage("NOT_PERFORMED", "INPUT_UNAVAILABLE")],
  });
  assert.deepEqual(offline.servicesUsed, [], "configured 'live' is not used");
});

test("diagnostics: scope requests log only scope names and the reason", async () => {
  const { requestScopes } = await import("../lib/addon/cards");
  const { logGmailRequest } = await import("../lib/addon/diagnostics");
  const lines: string[] = [];
  const saved = console.info;
  console.info = (...args: unknown[]) => lines.push(JSON.stringify(args));
  try {
    const body = requestScopes(
      [
        "https://www.googleapis.com/auth/userinfo.email",
        "ya29.not-a-scope",
        "user@example.com",
      ],
      "identity",
    );
    // Google still receives exactly what was asked for.
    assert.equal(body.requesting_google_scopes.scopes.length, 3);
    logGmailRequest("format=raw&id=msg-123", "ya29.leak");
    logGmailRequest("format=full", 403);
  } finally {
    console.info = saved;
  }
  assert.deepEqual(lines, [
    JSON.stringify([
      "Gmail Add-on permission requested",
      {
        reason: "identity",
        scopes: ["https://www.googleapis.com/auth/userinfo.email"],
        unlisted: 2,
      },
    ]),
    JSON.stringify([
      "Gmail Add-on Gmail API request",
      { format: "other", status: "ERROR" },
    ]),
    JSON.stringify([
      "Gmail Add-on Gmail API request",
      { format: "full", status: 403 },
    ]),
  ]);
});

test("diagnostics: the logged scope allowlist is exactly the approved deployment's three scopes", async () => {
  const { LOGGABLE_SCOPES } = await import("../lib/addon/diagnostics");
  const { readFileSync } = await import("node:fs");
  const deployment = JSON.parse(
    readFileSync("addon/deployment.template.json", "utf8"),
  ) as { oauthScopes: string[] };
  assert.deepEqual(
    [...LOGGABLE_SCOPES].sort(),
    [...deployment.oauthScopes].sort(),
  );
  assert.equal(LOGGABLE_SCOPES.length, 3);
  // A broader Gmail scope, even a real one, is never logged by name.
  const lines: unknown[] = [];
  const saved = console.info;
  console.info = (...args: unknown[]) => lines.push(args[1]);
  try {
    const { logScopeRequest } = await import("../lib/addon/diagnostics");
    logScopeRequest("start", [
      "https://www.googleapis.com/auth/gmail.readonly",
      "https://www.googleapis.com/auth/gmail.addons.execute",
    ]);
  } finally {
    console.info = saved;
  }
  assert.deepEqual(lines, [
    {
      reason: "start",
      scopes: ["https://www.googleapis.com/auth/gmail.addons.execute"],
      unlisted: 1,
    },
  ]);
});

/* ---------- SMTP trust anchor: Gmail's verified ARC seal ---------- */
const check = (raw: Buffer, dns: DnsResolver = workingDns) =>
  checkEmailAuthentication(raw, { resolve: dns });
const spfReason = async (raw: Buffer, dns?: DnsResolver) => {
  const result = await check(raw, dns);
  assert.ok(result.status !== "UNAVAILABLE");
  return result.data.spf === "UNKNOWN" ? result.unknown.spf : result.data.spf;
};

test("trust: Gmail's verified seal establishes the SMTP context; header text alone never does", async () => {
  assert.equal(await spfReason(RAW), "PASS");
  // The same headers, including a matching Received-SPF, but no seal.
  const lookalike = message([
    [
      "Received-SPF",
      "pass (google.com: domain of s@gmail.com designates 209.85.220.41 as permitted sender) client-ip=209.85.220.41;",
    ],
    ...GMAIL_HEADERS,
  ]);
  assert.equal(await spfReason(lookalike), "NO_TRUSTED_ARC_SEAL");
});

test("trust: a forged or tampered seal, or one by another domain or receiver, is not trusted", async () => {
  // Seal edited after signing: the signature no longer verifies.
  const tampered = Buffer.from(
    RAW.toString("latin1").replace("209.85.220.41 as", "8.8.8.8 as"),
    "latin1",
  );
  assert.equal(await spfReason(tampered), "NO_TRUSTED_ARC_SEAL");
  // A valid seal by a domain that is not the trusted receiver.
  const other = await sealAs(UNSEALED, {
    ip: "209.85.220.41",
    mailFrom: "s@gmail.com",
    signingDomain: "example.org",
  });
  const otherDns: DnsResolver = async (name, rrtype) =>
    name === "arc-test._domainkey.example.org"
      ? TEST_ARC_KEY_RECORD
      : workingDns(name, rrtype);
  assert.equal(await spfReason(other, otherDns), "UNTRUSTED_ARC_SEALER");
  // google.com's key, but results claimed for another receiver.
  const wrongReceiver = await sealAs(UNSEALED, {
    ip: "209.85.220.41",
    mailFrom: "s@gmail.com",
    authservId: "mx.attacker.example",
  });
  assert.equal(await spfReason(wrongReceiver), "UNTRUSTED_ARC_SEALER");
});

test("trust: the sealed IP must match the receiver's entry hop", async () => {
  const mismatch = await sealAsGmail(UNSEALED, {
    ip: "209.85.220.99",
    mailFrom: "s@gmail.com",
  });
  assert.equal(await spfReason(mismatch), "SMTP_CONTEXT_CONFLICT");
});

test("trust: a missing, null, malformed, duplicated or mismatched Return-Path never yields a definitive SPF", async () => {
  const withReturnPath = (...values: string[]) =>
    message([
      ...GMAIL_HEADERS.filter(([name]) => name !== "Return-Path"),
      ...values.map((value) => ["Return-Path", value] as const),
    ]);
  const seal = (raw: Buffer, mailFrom = "s@gmail.com") =>
    sealAsGmail(raw, { ip: "209.85.220.41", mailFrom });
  for (const raw of [
    withReturnPath(),
    withReturnPath("<>"),
    withReturnPath("not-an-address"),
    withReturnPath("<s@gmail.com>", "<x@other.example>"),
  ])
    assert.equal(await spfReason(await seal(raw)), "NO_VALID_RETURN_PATH");
  assert.equal(
    await spfReason(
      await seal(withReturnPath("<s@other.example>"), "s@gmail.com"),
    ),
    "RETURN_PATH_MISMATCH",
  );
});

test("trust: an ARC key lookup failure makes SPF UNKNOWN without affecting DKIM", async () => {
  const result = await check(RAW, async (name, rrtype) => {
    if (name === TEST_ARC_KEY_NAME) throw dnsError("ESERVFAIL");
    return workingDns(name, rrtype);
  });
  assert.ok(result.status === "PARTIAL");
  assert.equal(result.unknown.spf, "ARC_DNS_FAILURE");
  assert.equal(result.data.dkim, "NONE");
  assert.equal(result.unknown.dkim, undefined);
});

test("uploaded EML without a seal: SPF UNKNOWN, DKIM verified independently, DMARC PASS only on aligned DKIM", async () => {
  const { dkimSign } = await import("mailauth/lib/dkim/sign");
  const { generateKeyPairSync } = await import("node:crypto");
  const { privateKey, publicKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
  const body = message([
    [
      "Received",
      "from mail.sender.example (mail.sender.example [8.8.4.4]) by mx.example.net; Tue, 01 Dec 2026 13:10:00 -0800",
    ],
    ["Return-Path", "<bounce@sender.example>"],
    ["From", "Team <team@sender.example>"],
    ["To", "t@example.net"],
    ["Subject", "Upload"],
    ["Message-ID", "<u@sender.example>"],
  ]);
  const sign = async (domain: string) =>
    Buffer.concat([
      Buffer.from(
        (
          await dkimSign(body, {
            signatureData: [
              {
                signingDomain: domain,
                selector: "s1",
                privateKey: privateKey.export({ type: "pkcs8", format: "pem" }),
              },
            ],
          })
        ).signatures,
      ),
      body,
    ]);
  const key = [
    [
      `v=DKIM1; k=rsa; p=${publicKey.export({ type: "spki", format: "der" }).toString("base64")}`,
    ],
  ];
  const dns: DnsResolver = async (name, rrtype) => {
    if (rrtype === "A" && name === "example.com") return ["93.184.215.14"];
    if (name === "s1._domainkey.sender.example") return key;
    if (name === "s1._domainkey.unrelated.example") return key;
    if (rrtype === "TXT" && name === "sender.example")
      return [["v=spf1 ip4:8.8.4.4 -all"]];
    if (rrtype === "TXT" && name === "_dmarc.sender.example")
      return [["v=DMARC1; p=reject"]];
    throw dnsError("ENOTFOUND");
  };
  const aligned = await check(await sign("sender.example"), dns);
  assert.ok(aligned.status === "PARTIAL");
  assert.deepEqual(
    [aligned.data.spf, aligned.data.dkim, aligned.data.dmarc],
    ["UNKNOWN", "PASS", "PASS"],
  );
  assert.equal(aligned.unknown.spf, "NO_TRUSTED_ARC_SEAL");
  // A DKIM pass for an unrelated domain is not aligned: DMARC is not PASS,
  // and with SPF unknown it is not a definitive FAIL either.
  const unaligned = await check(await sign("unrelated.example"), dns);
  assert.ok(unaligned.status === "PARTIAL");
  assert.deepEqual(
    [unaligned.data.spf, unaligned.data.dkim, unaligned.data.dmarc],
    ["UNKNOWN", "PASS", "UNKNOWN"],
  );
});
