import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import {
  METADATA_FIELDS,
  METADATA_HEADERS,
  createMetadataGmail,
  parseMetadataMessage,
} from "../lib/gmail/metadata-core";
import {
  analyzeMetadata,
  connectingIp,
  type BasicInput,
} from "../lib/basic/engine";
import {
  emailContentKey,
  hostsOf,
  linkHostHash,
  linkHostKey,
  openEmailContent,
  sealEmailContent,
} from "../lib/email-content-core";
import {
  TierViolation,
  assertDeepCheck,
  assertNotBasic,
  enterDeepCheckUnchecked,
  runBasic,
} from "../lib/tier-context";
import { storableOutput } from "../lib/playbook/storable";
import { captureHeaders } from "../lib/headers-core";

const CANARY = "CANARY-BODY-TEXT";

/* ---------- Metadata-only Gmail client ---------- */

function fakeApi() {
  const calls: { method: string; params: Record<string, unknown> }[] = [];
  const record =
    (method: string, data: unknown = {}) =>
    async (params: Record<string, unknown>) => {
      calls.push({ method, params });
      return { data };
    };
  const message = {
    id: "m1",
    threadId: "t1",
    labelIds: ["INBOX"],
    snippet: CANARY,
    raw: CANARY,
    internalDate: "1700000000000",
    payload: {
      mimeType: "multipart/mixed; boundary=x",
      headers: [
        { name: "From", value: "A <a@sender.example>" },
        { name: "Subject", value: "Invoice" },
        { name: "X-Leak", value: CANARY },
        {
          name: "DKIM-Signature",
          value: "v=1; d=sender.example; s=k1; bh=HASH; b=SIG",
        },
      ],
      body: { data: CANARY },
      parts: [{ body: { data: CANARY } }],
    },
  };
  const api = {
    users: {
      getProfile: record("getProfile", { emailAddress: "x", historyId: "1" }),
      watch: record("watch", { historyId: "1", expiration: "1" }),
      stop: record("stop"),
      messages: {
        list: record("messages.list", { messages: [{ id: "m1" }] }),
        get: record("messages.get", message),
        modify: record("messages.modify"),
      },
      history: { list: record("history.list", { history: [] }) },
      labels: {
        list: record("labels.list", { labels: [] }),
        create: record("labels.create", { id: "L1" }),
      },
    },
  };
  return { api, calls };
}

test("the metadata client requests metadata only and drops anything else Google returns", async () => {
  const { api, calls } = fakeApi();
  const gmail = createMetadataGmail(api as never);
  const { message, dropped } = await gmail.getMetadata("m1");
  const request = calls.find((call) => call.method === "messages.get")!.params;
  assert.equal(request.format, "metadata");
  assert.deepEqual(request.metadataHeaders, [...METADATA_HEADERS]);
  assert.equal(request.fields, METADATA_FIELDS);
  assert(!METADATA_FIELDS.includes("snippet"));
  assert(!METADATA_FIELDS.includes("parts"));
  assert(!METADATA_FIELDS.includes("body"));
  assert(!METADATA_FIELDS.includes("raw"));
  assert.deepEqual(dropped.sort(), [
    "payload.body",
    "payload.parts",
    "raw",
    "snippet",
  ]);
  assert(!JSON.stringify(message).includes(CANARY), "no canary survives");
  assert.equal(message.mimeType, "multipart/mixed");
  assert.equal(
    message.headers.find((h) => h.name === "DKIM-Signature")!.value,
    "d=sender.example; s=k1",
  );
  const parsed = parseMetadataMessage(message);
  assert.equal(parsed.attachmentLikely, true);
  assert.equal(parsed.subject, "Invoice");
  assert.deepEqual(parsed.recipients.bcc, []);
});

test("the metadata client cannot read content, delete, trash, send, or touch non-MailShield labels", async () => {
  const { api, calls } = fakeApi();
  const gmail = createMetadataGmail(api as never);
  const surface = Object.keys(gmail).sort();
  assert.deepEqual(surface, [
    "createLabel",
    "getMetadata",
    "getProfile",
    "historyAdded",
    "labelIdsOf",
    "listLabels",
    "listMessageIds",
    "listMessagePage",
    "modifyMailShieldLabels",
    "stop",
    "watch",
  ]);
  for (const name of surface)
    assert(!/full|raw|attachment|trash|delete|send|draft/i.test(name), name);
  for (const forbidden of ["TRASH", "SPAM", "INBOX", "UNREAD"])
    await assert.rejects(
      () =>
        gmail.modifyMailShieldLabels(
          "m1",
          { addLabelIds: [forbidden], removeLabelIds: [] },
          ["L1"],
        ),
      /LABEL_NOT_MAILSHIELD/,
    );
  await gmail.modifyMailShieldLabels(
    "m1",
    { addLabelIds: ["L1"], removeLabelIds: [] },
    ["L1"],
  );
  assert.equal(
    calls.filter((call) => call.method === "messages.modify").length,
    1,
  );
  await gmail.labelIdsOf("m1");
  assert.equal(calls.at(-1)!.params.format, "minimal");
});

/* ---------- Basic Analysis engine ---------- */

const hdr = (headers: [string, string][]) =>
  captureHeaders(headers.map(([name, value]) => ({ name, value })));
function basicInput(extra: Partial<BasicInput> = {}): BasicInput {
  return {
    sender: "Billing <billing@sender.example>",
    replyTo: null,
    subject: "Your monthly statement",
    selectedHeaders: {
      authenticationResults:
        "mx.google.com; spf=pass smtp.mailfrom=sender.example; dkim=pass; dmarc=pass",
      messageId: "<1@sender.example>",
      returnPath: "<bounce@sender.example>",
    },
    rawHeaders: hdr([
      [
        "Received",
        "from mail.sender.example (mail.sender.example [8.8.4.4]) by mx.google.com; Mon, 30 Nov 2026 10:00:00 +0000",
      ],
    ]),
    lookups: { senderIp: "8.8.4.4", results: [] },
    ...extra,
  };
}

test("clean-looking metadata is LOW_RISK and explicitly not a confirmation of safety", () => {
  const result = analyzeMetadata(basicInput());
  assert.equal(result.classification, "LOW_RISK");
  assert.equal(result.preliminary, true);
  assert(result.score < 40);
  assert(result.notChecked.some((item) => /body/i.test(item)));
  assert(result.notChecked.some((item) => /attachments/i.test(item)));
  assert(result.explanation.some((line) => /not a confirmation/.test(line)));
  assert.match(result.scoreMeaning, /never a confirmation of safety/);
  assert(
    !["BENIGN", "SAFE", "CLEAN"].includes(result.classification as string),
  );
});

test("suspicious metadata raises a preliminary warning without any content", () => {
  const result = analyzeMetadata(
    basicInput({
      sender: '"PayPal Support" <alerts@paypa1-security.example>',
      replyTo: "collect@other.example",
      subject: "URGENT: verify your password now",
      selectedHeaders: {
        authenticationResults: "mx.google.com; spf=fail; dkim=fail; dmarc=fail",
        messageId: null,
        returnPath: "<b@third.example>",
      },
      lookups: {
        senderIp: "45.155.205.233",
        results: [
          {
            kind: "SENDER_IP",
            target: "45.155.205.233",
            status: "OK",
            verdict: "MALICIOUS",
            source: "abuseipdb",
          },
          {
            kind: "SENDER_DOMAIN",
            target: "paypa1-security.example",
            status: "OK",
            verdict: "MALICIOUS",
            source: "virustotal",
          },
        ],
      },
    }),
  );
  assert(["HIGH_RISK", "SUSPICIOUS"].includes(result.classification));
  assert(result.score >= 40);
  assert(
    !result.findings.some((item) => item.class === "CONFIRMED_MALICIOUS"),
    "metadata reputation is never a confirmation",
  );
  assert(
    result.findings.some(
      (item) => item.key === "domain:paypa1-security.example:reputation",
    ),
  );
  assert(result.findings.some((item) => item.key.startsWith("ip:")));
});

test("missing metadata is INCONCLUSIVE and unperformed lookups are listed, never safe", () => {
  const result = analyzeMetadata(
    basicInput({
      selectedHeaders: {
        authenticationResults: null,
        messageId: null,
        returnPath: null,
      },
      rawHeaders: null,
      lookups: {
        senderIp: null,
        results: [
          {
            kind: "SENDER_DOMAIN",
            target: "sender.example",
            status: "NOT_PERFORMED",
            reason: "CONSENT_REQUIRED",
          },
        ],
      },
    }),
  );
  assert.equal(result.classification, "INCONCLUSIVE");
  assert(
    result.notChecked.some((item) =>
      /Sender domain reputation: not performed \(CONSENT_REQUIRED\)/.test(item),
    ),
  );
});

test("the connecting IP is the newest public Received hop", () => {
  const headers = hdr([
    ["Received", "from a.example (a.example [10.0.0.1]) by internal"],
    ["Received", "from b.example (b.example [203.0.113.9]) by mx"],
    ["Received", "from c.example (c.example [8.8.8.8]) by mx.google.com"],
  ]);
  // 10.0.0.1 is private and 203.0.113.9 is a documentation range.
  assert.equal(connectingIp(headers), "8.8.8.8");
  assert.equal(connectingIp(null), null);
});

/* ---------- Encrypted content ---------- */

test("content is encrypted, bound to its owner and email, and links are hashed", () => {
  const master = randomBytes(32);
  const key = emailContentKey(master);
  const payload = {
    plainTextBody: CANARY,
    extractedLinks: [{ url: "https://Login.Example/x" }],
  };
  const sealed = sealEmailContent(payload, "u1", "e1", key);
  assert(!Buffer.from(sealed.ciphertext).includes(Buffer.from(CANARY)));
  const record = {
    ciphertext: sealed.ciphertext,
    keyVersion: sealed.keyVersion,
    userId: "u1",
    storedEmailId: "e1",
  };
  assert.deepEqual(openEmailContent(record, "u1", "e1", key), payload);
  assert.throws(() => openEmailContent(record, "u2", "e1", key), /FORBIDDEN/);
  assert.throws(() =>
    openEmailContent({ ...record, storedEmailId: "e2" }, "u1", "e2", key),
  );
  assert.throws(() =>
    openEmailContent(record, "u1", "e1", emailContentKey(randomBytes(32))),
  );
  const hostKey = linkHostKey(master);
  assert.deepEqual(hostsOf(payload.extractedLinks), ["login.example"]);
  assert.equal(
    linkHostHash("login.example", "u1", hostKey),
    linkHostHash("LOGIN.example", "u1", hostKey),
  );
  assert.notEqual(
    linkHostHash("login.example", "u1", hostKey),
    linkHostHash("login.example", "u2", hostKey),
  );
});

/* ---------- Tier context ---------- */

test("tier context: content operations need a Deep Check for the same email", () => {
  assert.throws(() => assertDeepCheck("u1", "e1", "read"), TierViolation);
  runBasic(() => {
    assert.throws(() => assertNotBasic("owner view"), TierViolation);
    assert.throws(() => assertDeepCheck("u1", "e1", "read"), TierViolation);
  });
  enterDeepCheckUnchecked(
    { kind: "DEEP_CHECK", userId: "u1", emailId: "e1", authorizationId: "a1" },
    () => {
      assert.doesNotThrow(() => assertDeepCheck("u1", "e1", "read"));
      assert.throws(() => assertDeepCheck("u1", "e2", "read"), TierViolation);
      assert.throws(() => assertDeepCheck("u2", "e1", "read"), TierViolation);
    },
  );
  assert.doesNotThrow(() => assertNotBasic("owner view"));
});

/* ---------- Stored Playbook output ---------- */

test("stored Playbook output keeps tool names and outcomes but not model text or arguments", () => {
  const stored = storableOutput({
    decision: "YES",
    trace: [{ turn: 1, text: `I read: ${CANARY}`, calls: ["get_headers"] }],
    toolCalls: [
      {
        turn: 1,
        tool: "get_headers",
        args: { quote: CANARY },
        status: "OK",
        evidenceKeys: ["k"],
      },
    ],
  }) as Record<string, unknown>;
  assert(!JSON.stringify(stored).includes(CANARY));
  assert.deepEqual(stored.trace, [{ turn: 1, calls: ["get_headers"] }]);
  assert.deepEqual(stored.toolCalls, [
    { turn: 1, tool: "get_headers", status: "OK", evidenceKeys: ["k"] },
  ]);
  assert.equal(stored.decision, "YES");
});

/* ---------- Review: reported vs verified authentication; tier labels ---------- */

test("Basic Analysis separates reported from verified authentication and never claims DKIM verification", () => {
  const withSpf = analyzeMetadata(
    basicInput({
      lookups: {
        senderIp: "8.8.4.4",
        results: [
          {
            kind: "SPF",
            target: "sender.example",
            status: "OK",
            verdict: "PASS",
            source: "dns",
          },
        ],
      },
    }),
  );
  assert.deepEqual(withSpf.authentication.spf, {
    reported: "PASS",
    verified: "PASS",
  });
  assert.equal(withSpf.authentication.dkim.reported, "PASS");
  assert.equal(withSpf.authentication.dkim.verified, "NOT_VERIFIED");
  assert.match(withSpf.authentication.dkim.note, /body/);
  assert.equal(withSpf.authentication.dmarc.verified, "NOT_VERIFIED");
  assert.equal(withSpf.authentication.reportedBy, "mx.google.com");
  assert(
    withSpf.checked.some((line) => /not independently verified/.test(line)),
  );
  assert(
    withSpf.notChecked.some((line) =>
      /DKIM signature re-verification/.test(line),
    ),
  );
  // The scored evidence keeps the tiers apart: DKIM is REPORTED, SPF VERIFIED.
  const tier = (key: string) =>
    withSpf.findings.find((item) => item.key === key)?.tier;
  assert.equal(tier("auth:spf"), "VERIFIED");
  assert.equal(tier("auth:dkim"), "REPORTED");
  assert.equal(tier("auth:dmarc"), "REPORTED");

  const noLookup = analyzeMetadata(basicInput());
  assert.equal(noLookup.authentication.spf.verified, "NOT_PERFORMED");
  const forged = analyzeMetadata(
    basicInput({
      selectedHeaders: {
        authenticationResults: "evil.example; spf=pass; dkim=pass; dmarc=pass",
        messageId: null,
        returnPath: null,
      },
    }),
  );
  assert.equal(forged.authentication.reportedBy, "unverified header");
});

test("Basic results are labelled metadata-only and preliminary everywhere they are stored", () => {
  const result = analyzeMetadata(basicInput());
  assert.equal(result.tier, "BASIC_METADATA");
  assert.equal(result.preliminary, true);
  assert(!("verdict" in result), "no Deep Check verdict field");
});
