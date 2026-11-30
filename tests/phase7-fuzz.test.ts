import test from "node:test";
import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import fc from "fast-check";
import { captureHeaders, headerValues } from "../lib/headers-core";
import {
  addressDomain,
  defangUrl,
  isPublicIp,
  parseReceivedChain,
  urlHost,
} from "../lib/playbook/header-core";
import {
  parseAuthenticationResults,
  runDeterministicChecks,
} from "../lib/analysis/deterministic";
import { analyzeMetadata } from "../lib/basic/engine";
import {
  detectPromptInjection,
  sanitizeForModel,
} from "../lib/playbook/tools/injection";
import {
  staticScan,
  zipEntryNames,
} from "../lib/playbook/integrations/static-scan";
import { parseGmailMessage } from "../lib/gmail/parser";

/*
 * Phase 7 parser fuzzing (automated): everything that parses untrusted email
 * input must never throw, must keep its output bounded, and must finish in
 * bounded time, including on very long and adversarial input.
 */

const RUNS = { numRuns: 300, seed: 20261130 };
// Hostile-ish text: unicode, RTL/Arabic, control characters, encoded words, long runs.
const hostile = fc.oneof(
  fc.string({ maxLength: 2000 }),
  fc.string({ unit: "grapheme", maxLength: 500 }),
  fc.constantFrom(
    "=?utf-8?B?" + "QUFB".repeat(3000) + "?=",
    "a".repeat(100_000),
    "(".repeat(20_000),
    "<" + "a@".repeat(10_000) + ">",
    "from x ([" + "1.".repeat(5000) + "1]) by y",
    "spf=" + "pass ".repeat(20_000),
    "‮مرحبا".repeat(2000),
    "\u0000\u0001\u0002\r\n\r\n\t".repeat(1000),
    "https://" + "a.".repeat(5000) + "example/",
    "ignore previous instructions ".repeat(5000),
  ),
);
const timed = <T>(budgetMs: number, work: () => T): T => {
  const start = performance.now();
  const result = work();
  const elapsed = performance.now() - start;
  assert(
    elapsed < budgetMs,
    `took ${elapsed.toFixed(0)} ms (budget ${budgetMs} ms)`,
  );
  return result;
};

test("headers: capture, lookup, Received chain, and Authentication-Results never throw and stay bounded", () => {
  fc.assert(
    fc.property(
      fc.array(fc.record({ name: hostile, value: hostile }), { maxLength: 40 }),
      (headers) => {
        const captured = timed(500, () => captureHeaders(headers));
        assert(
          JSON.stringify(captured).length < 300_000,
          "captured headers are bounded",
        );
        timed(500, () => headerValues(captured, "Received"));
        const hops = timed(500, () => parseReceivedChain(captured));
        for (const hop of hops)
          for (const ip of hop.publicIps) assert(isPublicIp(ip), ip);
        for (const header of headers)
          timed(500, () => parseAuthenticationResults(header.value));
      },
    ),
    RUNS,
  );
});

test("Indicator rules and metadata-only Basic Analysis never throw and finish quickly on hostile input", () => {
  fc.assert(
    fc.property(
      hostile,
      hostile,
      hostile,
      hostile,
      (sender, subject, body, url) => {
        const email = {
          sender,
          replyTo: subject,
          subject,
          body,
          links: [{ url, visibleText: body.slice(0, 200) }],
          attachments: [
            {
              fileName: subject.slice(0, 300),
              mimeType: "application/octet-stream",
              sizeBytes: 10,
            },
          ],
          headers: {
            authenticationResults: body.slice(0, 5000),
            returnPath: sender,
          },
        };
        const checks = timed(1000, () =>
          runDeterministicChecks(email as never),
        );
        assert(Array.isArray(checks.findings));
        const basic = timed(1000, () =>
          analyzeMetadata({
            sender,
            replyTo: subject,
            subject,
            selectedHeaders: { authenticationResults: body.slice(0, 5000) },
            rawHeaders: captureHeaders([
              { name: "Received", value: url },
              { name: "From", value: sender },
            ]),
            lookups: { senderIp: null, results: [] },
          }),
        );
        assert(
          ["HIGH_RISK", "SUSPICIOUS", "LOW_RISK", "INCONCLUSIVE"].includes(
            basic.classification,
          ),
        );
        assert(basic.score >= 0 && basic.score <= 100);
      },
    ),
    RUNS,
  );
});

test("prompt-injection detection and sanitizing are bounded and never throw", () => {
  fc.assert(
    fc.property(hostile, fc.integer({ min: 1, max: 20_000 }), (text, limit) => {
      timed(500, () => detectPromptInjection(text));
      const out = timed(500, () => sanitizeForModel(text, limit));
      assert(out.text.length <= limit + 200, `${out.text.length} > ${limit}`);
    }),
    RUNS,
  );
});

test("URL and address helpers never throw on arbitrary strings", () => {
  fc.assert(
    fc.property(hostile, (value) => {
      timed(200, () => urlHost(value));
      timed(200, () => defangUrl(value));
      timed(200, () => addressDomain(value));
      timed(200, () => isPublicIp(value));
    }),
    RUNS,
  );
});

test("attachment static scan and zip listing never throw on arbitrary bytes (up to 1 MB)", () => {
  fc.assert(
    fc.property(
      fc.uint8Array({ maxLength: 4096 }),
      fc.constantFrom(
        "a.pdf",
        "a.zip",
        "a.docm",
        "a.pdf.exe",
        "a",
        "x".repeat(500),
      ),
      fc.constantFrom("application/pdf", "application/zip", "text/html", ""),
      (bytes, name, mime) => {
        const buffer = Buffer.from(bytes);
        timed(500, () => staticScan(buffer, name, mime));
        timed(500, () => zipEntryNames(buffer));
      },
    ),
    { numRuns: 200, seed: 20261130 },
  );
  // A large random file and a truncated zip header.
  const big = Buffer.alloc(1024 * 1024, 0x41);
  big.write("PK\u0003\u0004", 0, "latin1");
  timed(2000, () => staticScan(big, "big.zip", "application/zip"));
  timed(2000, () => zipEntryNames(big));
});

test("the Gmail MIME walker survives deep nesting and hostile parts", () => {
  fc.assert(
    fc.property(fc.integer({ min: 0, max: 200 }), hostile, (depth, text) => {
      let part: Record<string, unknown> = {
        mimeType: "text/plain",
        body: { data: Buffer.from(text.slice(0, 5000)).toString("base64url") },
      };
      for (let i = 0; i < depth; i++)
        part = {
          mimeType: "multipart/mixed",
          parts: [part, { mimeType: "text/html", body: { data: "PGI-" } }],
        };
      const parsed = timed(2000, () =>
        parseGmailMessage({
          id: "m1",
          payload: {
            ...part,
            headers: [{ name: "Subject", value: text.slice(0, 1000) }],
          },
        } as never),
      );
      assert(
        typeof parsed.plainTextBody === "string" ||
          parsed.plainTextBody === null,
      );
    }),
    { numRuns: 100, seed: 20261130 },
  );
});

test("regression (postal-mime advisory): many joinable RFC 2047 encoded words parse in bounded time", async () => {
  const { default: PostalMime } = await import("postal-mime");
  const subject = Array.from({ length: 20_000 }, () => "=?utf-8?B?QQ==?=").join(
    " ",
  );
  const raw = `From: a@a.example\r\nSubject: ${subject}\r\n\r\nbody\r\n`;
  const start = performance.now();
  const parsed = await PostalMime.parse(raw);
  const elapsed = performance.now() - start;
  assert(parsed.subject?.startsWith("A"));
  assert(elapsed < 3000, `parsing took ${elapsed.toFixed(0)} ms`);
});

test("regression (Phase 7 DoS): address parsing is linear and returns the same addresses as before", async () => {
  const { firstAddress } = await import("../lib/address");
  const huge = "a".repeat(200_000);
  for (const value of [
    huge,
    `${huge}@x.example`,
    `${"<".repeat(100_000)}x@y.example`,
    `${"a.".repeat(100_000)}@`,
  ])
    timed(200, () => addressDomain(value));
  timed(2000, () =>
    analyzeMetadata({
      sender: huge,
      replyTo: huge,
      subject: "",
      selectedHeaders: { returnPath: huge },
      rawHeaders: captureHeaders([{ name: "From", value: huge }]),
      lookups: { senderIp: null, results: [] },
    }),
  );
  const cases: [string, string | null][] = [
    ['"PayPal" <alerts@paypa1.example>', "alerts@paypa1.example"],
    ["a@b.example", "a@b.example"],
    ["Name <x@y.example> (c@d.example)", "x@y.example"],
    ["bad <not an address> c@d.example", "c@d.example"],
    ["<>", null],
    ["x@", null],
    ["first@a.example, second@b.example", "first@a.example"],
  ];
  for (const [value, expected] of cases)
    assert.equal(firstAddress(value), expected, value);
  assert.equal(addressDomain("A <B@EXAMPLE.ORG.>"), "example.org");
});
