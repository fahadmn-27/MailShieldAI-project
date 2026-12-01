import test from "node:test";
import assert from "node:assert/strict";
import fc from "fast-check";
import {
  assessRisk,
  type BehavioralInput,
  type IndicatorInput,
  type PlaybookInput,
  type RiskInput,
} from "../lib/risk/engine";
import { RISK_ENGINE_VERSION } from "../lib/risk/rules";

/*
 * Phase 7: unified Risk Engine validation. A regression test for the defect
 * found by the Phase 7 dataset evaluation, and property-based tests
 * (fast-check) over randomly generated engine results.
 */

const CHECK_IDS = [
  "attachment.double_extension",
  "attachment.executable_or_script",
  "attachment.unusual_extension",
  "content.payment_request",
  "content.urgency_or_credentials",
  "sender.display_address_mismatch",
  "sender.missing_or_malformed",
  "sender.reply_to_domain_mismatch",
  "url.ip_address",
  "url.lookalike_or_punycode",
  "url.shortener",
  "url.visible_destination_mismatch",
  "authentication.spf_failure",
  "authentication.dkim_failure",
  "authentication.dmarc_failure",
];
const SHA = "a".repeat(64);

const finding = fc.record({
  checkId: fc.constantFrom(...CHECK_IDS),
  severity: fc.constantFrom("LOW", "MEDIUM", "HIGH") as fc.Arbitrary<
    "LOW" | "MEDIUM" | "HIGH"
  >,
  supportingValue: fc.constantFrom(
    "x.example",
    "verify now",
    "invoice.pdf.exe",
  ),
});
const indicator: fc.Arbitrary<IndicatorInput | null> = fc.option(
  fc.record({
    origin: fc.constant("RECOMPUTED" as const),
    findings: fc.array(finding, { maxLength: 6 }),
  }),
  { nil: null },
);
type Evidence = PlaybookInput["evidence"][number];
const evidenceItem: fc.Arbitrary<Evidence> = fc.oneof(
  fc.record({
    dedupKey: fc.constantFrom(
      "authverify:spf",
      "authverify:dkim",
      "authverify:dmarc",
    ),
    kind: fc.constant("auth_verification"),
    value: fc.constantFrom("PASS", "FAIL", "UNKNOWN", "NONE"),
    observation: fc.constant("OBSERVED"),
    source: fc.constant("dns"),
    simulated: fc.boolean(),
  }),
  fc.record({
    dedupKey: fc.constantFrom("iprep:198.51.100.7", "iprep:192.0.2.9"),
    kind: fc.constant("ip_reputation"),
    value: fc.constantFrom(
      "MALICIOUS",
      "SUSPICIOUS",
      "CLEAN",
      "UNKNOWN",
      "LOW_RISK",
    ),
    observation: fc.constant("OBSERVED"),
    source: fc.constant("abuseipdb+ipinfo"),
    simulated: fc.boolean(),
  }),
  fc.record({
    dedupKey: fc.constantFrom(
      "urlrep:https://a.example/",
      "urlrep:https://b.example/x",
    ),
    kind: fc.constant("url_reputation"),
    value: fc.constantFrom("MALICIOUS", "SUSPICIOUS", "CLEAN", "UNKNOWN"),
    observation: fc.constant("OBSERVED"),
    source: fc.constant("virustotal+urlscan"),
    simulated: fc.boolean(),
  }),
  fc.record({
    dedupKey: fc.constant(`filerep:${SHA}`),
    kind: fc.constant("file_reputation"),
    value: fc.constantFrom("MALICIOUS", "SUSPICIOUS", "CLEAN", "UNKNOWN"),
    observation: fc.constant("OBSERVED"),
    source: fc.constant("virustotal"),
    simulated: fc.boolean(),
  }),
  fc.record({
    dedupKey: fc.constantFrom(...CHECK_IDS.map((id) => `rule:${id}`)),
    kind: fc.constant("rule_flag"),
    value: fc.constant("x"),
    observation: fc.constantFrom("SUSPICIOUS", "OBSERVED"),
    source: fc.constant("local.indicator_engine"),
    simulated: fc.boolean(),
  }),
);
const playbook: fc.Arbitrary<PlaybookInput | null> = fc.option(
  fc.record({
    runId: fc.constant("run"),
    status: fc.constantFrom(
      "COMPLETED",
      "COMPLETED_WITH_GAPS",
      "FAILED",
      "RUNNING",
    ),
    verdictPublished: fc.boolean(),
    verdict: fc.constantFrom(
      "MALICIOUS_PHISHING",
      "BENIGN",
      "INCONCLUSIVE",
      "SPAM_BULK",
      "INCOMPLETE",
    ),
    confidence: fc.constantFrom("LOW", "MEDIUM", "HIGH", null),
    evidence: fc.array(evidenceItem, { maxLength: 8 }),
    securityGaps: fc.array(
      fc.constantFrom("url_analysis.url_reputation:RATE_LIMITED"),
      { maxLength: 1 },
    ),
    unknownEvidence: fc.array(fc.constantFrom("iprep:198.51.100.7"), {
      maxLength: 1,
    }),
    documentationGaps: fc.constant([]),
  }),
  { nil: null },
);
const behavioral: fc.Arbitrary<BehavioralInput | null> = fc.option(
  fc.record({
    classification: fc.constantFrom(
      "PHISHING",
      "LEGITIMATE",
      "SUSPICIOUS",
      "SPAM",
    ),
    aiScore: fc.integer({ min: 0, max: 100 }),
    confidence: fc.constantFrom("LOW", "MEDIUM", "HIGH") as fc.Arbitrary<
      "LOW" | "MEDIUM" | "HIGH"
    >,
    evidence: fc.constant([]),
    humanReviewRecommended: fc.boolean(),
    userMarkedNotThreat: fc.boolean(),
  }),
  { nil: null },
);
const input: fc.Arbitrary<RiskInput> = fc.record({
  behavioral,
  indicator,
  playbook,
  attachments: fc.constant([{ fileName: "a.pdf", sha256: SHA }]),
});
const WARN = ["MALICIOUS", "SUSPICIOUS"];
const RUNS = { numRuns: 400, seed: 20261130 };

test(`regression (${RISK_ENGINE_VERSION}): an UNKNOWN verification never erases a reported authentication FAIL`, () => {
  const reported: RiskInput["indicator"] = {
    origin: "RECOMPUTED",
    findings: ["spf", "dkim", "dmarc"].map((m) => ({
      checkId: `authentication.${m}_failure`,
      severity: "MEDIUM" as const,
      supportingValue: "fail",
    })),
  };
  const run = (value: string) =>
    assessRisk({
      behavioral: null,
      indicator: reported,
      attachments: [],
      playbook: {
        runId: "r",
        status: "COMPLETED",
        verdict: "INCONCLUSIVE",
        confidence: null,
        evidence: ["spf", "dkim", "dmarc"].map((m) => ({
          dedupKey: `authverify:${m}`,
          kind: "auth_verification",
          value,
          observation: "OBSERVED",
          source: "dns",
          simulated: false,
        })),
        securityGaps: [],
        unknownEvidence: [],
        documentationGaps: [],
      },
    });
  const alone = assessRisk({
    behavioral: null,
    indicator: reported,
    playbook: null,
    attachments: [],
  });
  const unknown = run("UNKNOWN");
  assert.equal(
    unknown.score,
    alone.score,
    "DNS verification without an answer changes nothing",
  );
  assert(WARN.includes(unknown.verdict));
  for (const key of ["auth:spf", "auth:dkim", "auth:dmarc"])
    assert.equal(
      unknown.evidence.find((e) => e.key === key)!.class,
      "SUSPICIOUS",
    );
  // A conclusive verification still takes precedence (documented behaviour).
  const verifiedPass = run("PASS");
  assert(verifiedPass.score < alone.score);
  assert(
    verifiedPass.conflicts.some(
      (c) => c.type === "AUTHENTICATION" && c.resolved,
    ),
  );
  const verifiedFail = run("FAIL");
  assert(verifiedFail.score >= alone.score);
});

test("property: adding evidence with no usable result never lowers the score or removes a warning", () => {
  fc.assert(
    fc.property(
      input,
      fc.constantFrom(
        "authverify:spf",
        "iprep:198.51.100.7",
        "urlrep:https://a.example/",
        `filerep:${SHA}`,
      ),
      (base, key) => {
        const before = assessRisk(base);
        const extra: Evidence = {
          dedupKey: key,
          kind: "x",
          value: "UNKNOWN",
          observation: "OBSERVED",
          source: "dns",
          simulated: false,
        };
        const play: PlaybookInput = base.playbook
          ? { ...base.playbook, evidence: [...base.playbook.evidence, extra] }
          : {
              runId: "r",
              status: "COMPLETED",
              verdict: "INCONCLUSIVE",
              confidence: null,
              evidence: [extra],
              securityGaps: [],
              unknownEvidence: [],
              documentationGaps: [],
            };
        const after = assessRisk({ ...base, playbook: play });
        assert(
          after.score >= before.score,
          `${before.score} -> ${after.score}`,
        );
        if (WARN.includes(before.verdict)) assert(WARN.includes(after.verdict));
      },
    ),
    RUNS,
  );
});

test("property: BENIGN only with complete coverage, no security gaps, no UNKNOWN evidence, and no risky engine", () => {
  fc.assert(
    fc.property(input, (value) => {
      const result = assessRisk(value);
      if (result.verdict !== "BENIGN") return;
      assert(value.playbook, "BENIGN needs the investigation");
      assert.equal(value.playbook.securityGaps.length, 0);
      assert.equal(value.playbook.unknownEvidence.length, 0);
      assert.equal(result.completeness.level, "COMPLETE");
      assert(
        !result.evidence.some(
          (e) => e.class === "SUSPICIOUS" || e.class === "CONFIRMED_MALICIOUS",
        ),
      );
    }),
    RUNS,
  );
});

test("property: simulated evidence never becomes CONFIRMED_MALICIOUS; real confirmed evidence always yields MALICIOUS", () => {
  fc.assert(
    fc.property(input, (value) => {
      const result = assessRisk(value);
      for (const item of result.evidence)
        if (item.class === "CONFIRMED_MALICIOUS")
          assert.equal(item.simulated, false);
      if (result.evidence.some((e) => e.class === "CONFIRMED_MALICIOUS"))
        assert.equal(result.verdict, "MALICIOUS");
    }),
    RUNS,
  );
});

test("property: duplicated evidence counts once, scores stay in 0-100, and results are deterministic", () => {
  fc.assert(
    fc.property(input, (value) => {
      const once = assessRisk(value);
      assert(once.score >= 0 && once.score <= 100);
      const again = assessRisk(value);
      assert.equal(again.score, once.score);
      assert.equal(again.verdict, once.verdict);
      if (!value.playbook) return;
      const doubled = assessRisk({
        ...value,
        playbook: {
          ...value.playbook,
          evidence: [...value.playbook.evidence, ...value.playbook.evidence],
        },
      });
      assert.equal(doubled.score, once.score);
      assert.equal(doubled.verdict, once.verdict);
    }),
    RUNS,
  );
});

test("property: a user's 'not a threat' mark never changes the score", () => {
  fc.assert(
    fc.property(input, (value) => {
      if (!value.behavioral) return;
      const a = assessRisk({
        ...value,
        behavioral: { ...value.behavioral, userMarkedNotThreat: false },
      });
      const b = assessRisk({
        ...value,
        behavioral: { ...value.behavioral, userMarkedNotThreat: true },
      });
      assert.equal(a.score, b.score);
      assert.equal(a.verdict, b.verdict);
    }),
    RUNS,
  );
});
