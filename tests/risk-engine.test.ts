import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  assessRisk,
  type BehavioralInput,
  type IndicatorInput,
  type PlaybookInput,
  type RiskInput,
} from "../lib/risk/engine";
import {
  CONFIDENCE_MAX,
  RISK_ENGINE_VERSION,
  SCORE_MEANING,
} from "../lib/risk/rules";
import { finalRiskScore, severityForScore } from "../lib/analysis/scoring";

/* ---------- Mocked engine results ---------- */
const SHA = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
const beh = (
  classification: string,
  aiScore: number,
  confidence: BehavioralInput["confidence"] = "HIGH",
  extra: Partial<BehavioralInput> = {},
): BehavioralInput => ({
  classification,
  aiScore,
  confidence,
  evidence: [{ source: "BODY", label: "Model note", exactValue: "text" }],
  humanReviewRecommended: false,
  userMarkedNotThreat: false,
  ...extra,
});
const ind = (
  ...findings: [string, "LOW" | "MEDIUM" | "HIGH", string][]
): IndicatorInput => ({
  origin: "REPORT",
  findings: findings.map(([checkId, severity, supportingValue]) => ({
    checkId,
    severity,
    supportingValue,
  })),
});
type Ev = PlaybookInput["evidence"][number];
const ev = (
  dedupKey: string,
  value: string,
  observation: string,
  source = "local",
  simulated = false,
): Ev => ({
  dedupKey,
  kind: dedupKey.split(":")[0],
  value,
  observation,
  source,
  simulated,
});
const pb = (
  verdict: string,
  evidence: Ev[],
  extra: Partial<PlaybookInput> = {},
): PlaybookInput => ({
  runId: "run-1",
  status: "COMPLETED",
  verdict,
  confidence: "HIGH",
  evidence,
  securityGaps: [],
  unknownEvidence: [],
  documentationGaps: [],
  ...extra,
});
const CLEAN_EVIDENCE = [
  ev("authverify:spf", "PASS", "CLEAN", "dns"),
  ev("authverify:dkim", "PASS", "CLEAN", "dns"),
  ev("authverify:dmarc", "PASS", "CLEAN", "dns"),
  ev("ip:8.8.4.4", "8.8.4.4", "OBSERVED", "local.header_parser"),
  ev("iprep:8.8.4.4", "LOW_RISK", "OBSERVED", "abuseipdb+ipinfo"),
  ev(
    "urlrep:https://news.sender.example/update",
    "CLEAN",
    "CLEAN",
    "virustotal",
  ),
  ev(
    "host:news.sender.example",
    "news.sender.example",
    "OBSERVED",
    "local.url_extractor",
  ),
];
const input = (parts: Partial<RiskInput>): RiskInput => ({
  behavioral: null,
  indicator: ind(),
  playbook: null,
  attachments: [],
  ...parts,
});
const classes = (result: ReturnType<typeof assessRisk>, cls: string) =>
  result.evidence.filter((item) => item.class === cls).map((item) => item.key);

/* ---------- Benign, missing data, unavailable services ---------- */
test("a fully verified benign email is BENIGN with high confidence and complete coverage", () => {
  const result = assessRisk(
    input({
      behavioral: beh("LEGITIMATE", 5),
      playbook: pb("BENIGN", CLEAN_EVIDENCE),
    }),
  );
  assert.deepEqual(
    [result.verdict, result.level, result.completeness.level],
    ["BENIGN", "LOW", "COMPLETE"],
  );
  assert(result.score < 20);
  assert.equal(result.confidence.level, "HIGH");
  assert.equal(result.version, RISK_ENGINE_VERSION);
  assert(classes(result, "BENIGN_SIGNAL").includes("auth:dmarc"));
  assert(
    classes(result, "NEUTRAL").includes("ip:8.8.4.4:reputation"),
    "LOW_RISK is neutral, not a benign signal",
  );
});

test("missing engines are missing checks, never evidence of safety", () => {
  const noPlaybook = assessRisk(input({ behavioral: beh("LEGITIMATE", 5) }));
  assert.equal(noPlaybook.verdict, "INCONCLUSIVE");
  assert.equal(noPlaybook.completeness.level, "PARTIAL");
  assert(
    noPlaybook.completeness.missingChecks.some((item) =>
      item.startsWith("engine:playbook"),
    ),
  );
  assert(classes(noPlaybook, "MISSING_CHECK").length >= 1);
  const nothing = assessRisk(input({ indicator: null }));
  assert.equal(nothing.verdict, "INCONCLUSIVE");
  assert.equal(nothing.completeness.level, "MINIMAL");
  assert.equal(nothing.confidence.level, "LOW");
  assert(
    nothing.explanation.some((line) => line.includes("never treated as safe")),
  );
});

test("unavailable services and UNKNOWN results block BENIGN and lower completeness", () => {
  const unavailable = assessRisk(
    input({
      behavioral: beh("LEGITIMATE", 5),
      playbook: pb(
        "INCONCLUSIVE",
        CLEAN_EVIDENCE.filter((item) => !item.dedupKey.startsWith("iprep")),
        {
          securityGaps: [
            "header_analysis.ip_reputation:SERVICE_UNAVAILABLE",
            "url_analysis.url_reputation:RATE_LIMITED",
          ],
        },
      ),
    }),
  );
  assert.equal(unavailable.verdict, "INCONCLUSIVE");
  assert.equal(unavailable.completeness.score, 100 - 16);
  assert.deepEqual(unavailable.completeness.missingChecks, [
    "header_analysis.ip_reputation:SERVICE_UNAVAILABLE",
    "url_analysis.url_reputation:RATE_LIMITED",
  ]);

  const unknown = assessRisk(
    input({
      behavioral: beh("LEGITIMATE", 5),
      playbook: pb(
        "BENIGN",
        [
          ...CLEAN_EVIDENCE,
          ev(`filerep:${SHA}`, "UNKNOWN", "UNKNOWN", "virustotal"),
        ],
        { unknownEvidence: [`filerep:${SHA}`] },
      ),
    }),
  );
  assert.equal(
    unknown.verdict,
    "INCONCLUSIVE",
    "an unseen file hash is unverified, not clean",
  );
  assert.deepEqual(unknown.completeness.unknownResults, [
    `file:${SHA}:reputation`,
  ]);
});

/* ---------- Confirmed malicious precedence ---------- */
test("a confirmed malicious attachment outweighs a confident LEGITIMATE classification", () => {
  const result = assessRisk(
    input({
      behavioral: beh("LEGITIMATE", 3, "HIGH"),
      playbook: pb("MALICIOUS_PHISHING", [
        ...CLEAN_EVIDENCE,
        ev(`sha256:${SHA}`, SHA, "OBSERVED"),
        ev(`filerep:${SHA}`, "MALICIOUS", "MALICIOUS", "virustotal"),
      ]),
      attachments: [{ fileName: "invoice.pdf", sha256: SHA }],
    }),
  );
  assert.deepEqual([result.verdict, result.level], ["MALICIOUS", "CRITICAL"]);
  assert(result.score >= 90);
  assert.deepEqual(classes(result, "CONFIRMED_MALICIOUS"), [
    `file:${SHA}:reputation`,
  ]);
  const conflict = result.conflicts.find(
    (item) => item.type === "ENGINE_VERDICT",
  )!;
  assert.deepEqual(
    [conflict.between, conflict.resolved],
    [["playbook", "behavioral"], true],
  );
  assert.match(conflict.resolution, /evidence precedence/);
  assert(result.explanation.some((line) => line.includes("floor of 90")));
});

test("benign signals never lower a confirmed score, and many neutral items do not dilute it (no averaging)", () => {
  const malicious = [
    ev(`filerep:${SHA}`, "MALICIOUS", "MALICIOUS", "virustotal"),
  ];
  const lean = assessRisk(
    input({ playbook: pb("MALICIOUS_PHISHING", malicious) }),
  );
  const padded = assessRisk(
    input({
      behavioral: beh("LEGITIMATE", 0),
      playbook: pb("MALICIOUS_PHISHING", [
        ...malicious,
        ...CLEAN_EVIDENCE,
        ...Array.from({ length: 30 }, (_, i) =>
          ev(`host:h${i}.example`, `h${i}.example`, "OBSERVED"),
        ),
      ]),
    }),
  );
  assert.equal(padded.score, lean.score);
  assert.equal(padded.verdict, "MALICIOUS");
});

test("a phishing URL confirmed by reputation is MALICIOUS, and the same rule from two engines is one item", () => {
  const result = assessRisk(
    input({
      behavioral: beh("PHISHING", 90),
      indicator: ind([
        "url.lookalike_or_punycode",
        "HIGH",
        "xn--paypl-3ve.example",
      ]),
      playbook: pb("MALICIOUS_PHISHING", [
        ev(
          "rule:url.lookalike_or_punycode:xn--paypl-3ve.example",
          "xn--paypl-3ve.example",
          "SUSPICIOUS",
          "local.indicator_engine",
        ),
        ev(
          "urlrep:https://xn--paypl-3ve.example/login",
          "MALICIOUS",
          "MALICIOUS",
          "virustotal+urlscan",
        ),
      ]),
    }),
  );
  assert.deepEqual([result.verdict, result.level], ["MALICIOUS", "CRITICAL"]);
  const lookalike = result.evidence.find(
    (item) => item.key === "url:xn--paypl-3ve.example:lookalike",
  )!;
  assert.deepEqual(lookalike.sources.map((source) => source.engine).sort(), [
    "indicator",
    "playbook",
  ]);
  assert.equal(
    result.evidence.filter(
      (item) => item.key === "url:xn--paypl-3ve.example:lookalike",
    ).length,
    1,
  );
  assert.equal(result.conflicts.length, 0, "all engines agree");
});

test("two confirmed families raise the floor to 95; simulated results are never confirmed", () => {
  const two = assessRisk(
    input({
      playbook: pb("MALICIOUS_PHISHING", [
        ev(`filerep:${SHA}`, "MALICIOUS", "MALICIOUS", "virustotal"),
        ev(
          "urlrep:https://bad.example/",
          "MALICIOUS",
          "MALICIOUS",
          "virustotal",
        ),
      ]),
    }),
  );
  assert(two.score >= 95, "95 is a floor; combined evidence may exceed it");
  assert(two.explanation.some((line) => line.includes("floor of 95")));
  const simulated = assessRisk(
    input({
      playbook: pb("MALICIOUS_PHISHING", [
        ev(`filerep:${SHA}`, "MALICIOUS", "MALICIOUS", "mock.virustotal", true),
      ]),
    }),
  );
  assert.deepEqual(classes(simulated, "CONFIRMED_MALICIOUS"), []);
  assert(simulated.score < 90);
  assert.equal(
    simulated.evidence.find((item) => item.key === `file:${SHA}:reputation`)!
      .simulated,
    true,
  );
});

test("an abusive sending IP is suspicious, not confirmed malicious", () => {
  const result = assessRisk(
    input({
      playbook: pb("INCONCLUSIVE", [
        ev("iprep:45.155.205.233", "MALICIOUS", "MALICIOUS", "abuseipdb"),
      ]),
    }),
  );
  assert.deepEqual(classes(result, "CONFIRMED_MALICIOUS"), []);
  assert.deepEqual(classes(result, "SUSPICIOUS"), [
    "ip:45.155.205.233:reputation",
  ]);
});

/* ---------- Authentication and duplicates ---------- */
test("SPF, DKIM, and DMARC failures are deduplicated across engines and capped as one correlated family", () => {
  const verified = [
    ev("authverify:spf", "FAIL", "SUSPICIOUS", "dns"),
    ev("authverify:dkim", "FAIL", "SUSPICIOUS", "dns"),
    ev("authverify:dmarc", "FAIL", "SUSPICIOUS", "dns"),
  ];
  const once = assessRisk(input({ playbook: pb("INCONCLUSIVE", verified) }));
  const repeated = assessRisk(
    input({
      indicator: ind(
        ["authentication.spf_failure", "MEDIUM", "spf=fail"],
        ["authentication.dkim_failure", "MEDIUM", "dkim=fail"],
        ["authentication.dmarc_failure", "MEDIUM", "dmarc=fail"],
      ),
      playbook: pb("INCONCLUSIVE", [
        ...verified,
        ev("auth:spf", "FAIL", "SUSPICIOUS", "local.header_parser"),
        ev("auth:dkim", "FAIL", "SUSPICIOUS", "local.header_parser"),
        ev("auth:dmarc", "FAIL", "SUSPICIOUS", "local.header_parser"),
      ]),
    }),
  );
  assert.equal(
    repeated.score,
    once.score,
    "reported duplicates of verified failures add nothing",
  );
  assert.equal(
    once.families.find((item) => item.family === "authentication")!.combined,
    0.6,
    "capped",
  );
  assert.equal(once.score, 60);
  assert.equal(once.verdict, "SUSPICIOUS");
  const dmarc = repeated.evidence.find((item) => item.key === "auth:dmarc")!;
  assert.equal(dmarc.tier, "VERIFIED");
  assert.equal(
    dmarc.sources.length,
    3,
    "verified, reported header, and indicator rule merged",
  );
});

test("a verified pass overrides a reported failure and the conflict is explained", () => {
  const result = assessRisk(
    input({
      indicator: ind(["authentication.spf_failure", "MEDIUM", "spf=fail"]),
      playbook: pb("BENIGN", [
        ...CLEAN_EVIDENCE,
        ev("auth:spf", "FAIL", "SUSPICIOUS", "local.header_parser"),
      ]),
      behavioral: beh("LEGITIMATE", 5),
    }),
  );
  const spf = result.evidence.find((item) => item.key === "auth:spf")!;
  assert.deepEqual(
    [spf.class, spf.value, spf.tier],
    ["BENIGN_SIGNAL", "PASS", "VERIFIED"],
  );
  const conflict = result.conflicts.find(
    (item) => item.type === "AUTHENTICATION",
  )!;
  assert.equal(conflict.resolved, true);
  assert.match(conflict.resolution, /tier precedence/);
});

test("duplicate evidence from three sources counts once", () => {
  const single = assessRisk(
    input({
      indicator: ind([
        "sender.reply_to_domain_mismatch",
        "MEDIUM",
        "a.example -> b.example",
      ]),
    }),
  );
  const triple = assessRisk(
    input({
      indicator: ind([
        "sender.reply_to_domain_mismatch",
        "MEDIUM",
        "a.example -> b.example",
      ]),
      playbook: pb("INCONCLUSIVE", [
        ev(
          "rule:sender.reply_to_domain_mismatch",
          "a.example -> b.example",
          "SUSPICIOUS",
          "local.indicator_engine",
        ),
        ev(
          "header:reply_to_domain_mismatch",
          "Reply-To b.example differs from From a.example",
          "SUSPICIOUS",
          "local.header_parser",
        ),
      ]),
    }),
  );
  assert.equal(triple.score, single.score);
  const item = triple.evidence.find(
    (entry) => entry.key === "identity:reply_to_mismatch",
  )!;
  assert.equal(item.sources.length, 3);
  assert.equal(
    item.tier,
    "LOCAL_ANALYSIS",
    "the header analysis outranks the plain rule",
  );
});

/* ---------- Conflicts and engine bounds ---------- */
test("an unresolved disagreement blocks BENIGN, lowers confidence, and asks for review", () => {
  const result = assessRisk(
    input({
      behavioral: beh("SUSPICIOUS", 55, "MEDIUM"),
      indicator: ind(["content.urgency_or_credentials", "MEDIUM", "urgent"]),
      playbook: pb("BENIGN", CLEAN_EVIDENCE),
    }),
  );
  const conflict = result.conflicts.find(
    (item) => item.type === "ENGINE_VERDICT" && !item.resolved,
  );
  assert(conflict, "behavioral vs playbook is unresolved");
  assert.notEqual(result.verdict, "BENIGN");
  assert.equal(result.humanReviewRecommended, true);
  assert(
    result.confidence.factors.some((factor) =>
      factor.includes("unresolved conflicts"),
    ),
  );
});

test("one engine alone cannot make an email MALICIOUS without evidence, and LEGITIMATE never subtracts", () => {
  const onlyModel = assessRisk(
    input({ behavioral: beh("PHISHING", 100, "HIGH") }),
  );
  assert.equal(onlyModel.behavioralTerm, 0.6);
  assert.deepEqual([onlyModel.score, onlyModel.verdict], [60, "SUSPICIOUS"]);
  const rules = ind(
    ["sender.display_address_mismatch", "HIGH", "x"],
    ["content.payment_request", "HIGH", "wire"],
  );
  const withLegit = assessRisk(
    input({ behavioral: beh("LEGITIMATE", 0), indicator: rules }),
  );
  const without = assessRisk(input({ indicator: rules }));
  assert.equal(withLegit.score, without.score);
});

test("spam is classified as SPAM_BULK only without suspicious evidence; user corrections never change the score", () => {
  assert.equal(
    assessRisk(
      input({
        behavioral: beh("SPAM", 15, "MEDIUM"),
        playbook: pb("SPAM_BULK", CLEAN_EVIDENCE),
      }),
    ).verdict,
    "SPAM_BULK",
  );
  const corrected = assessRisk(
    input({
      behavioral: beh("PHISHING", 90, "HIGH", { userMarkedNotThreat: true }),
    }),
  );
  const original = assessRisk(
    input({ behavioral: beh("PHISHING", 90, "HIGH") }),
  );
  assert.equal(corrected.score, original.score);
  assert.equal(corrected.userCorrection, true);
  assert(
    corrected.explanation.some((line) =>
      line.includes("does not change the risk score"),
    ),
  );
});

test("severity, confidence, and completeness are independent outputs", () => {
  // High severity with low completeness: the score stays high, completeness and confidence reflect the gaps.
  const result = assessRisk(
    input({
      indicator: null,
      playbook: pb(
        "MALICIOUS_PHISHING",
        [ev(`filerep:${SHA}`, "MALICIOUS", "MALICIOUS", "virustotal")],
        {
          securityGaps: [
            "header_analysis.verify_authentication:SERVICE_UNAVAILABLE",
          ],
        },
      ),
    }),
  );
  assert.equal(result.level, "CRITICAL");
  assert.notEqual(result.completeness.level, "COMPLETE");
  assert.ok(result.confidence.score < 1);
});

test("the assessment is deterministic and independent of evidence order", () => {
  const evidence = [
    ...CLEAN_EVIDENCE,
    ev("rule:content.urgency_or_credentials", "urgent", "SUSPICIOUS"),
    ev("authverify:dmarc", "FAIL", "SUSPICIOUS", "dns"),
  ];
  const a = assessRisk(
    input({
      behavioral: beh("SUSPICIOUS", 50, "MEDIUM"),
      playbook: pb("INCONCLUSIVE", evidence),
    }),
  );
  const b = assessRisk(
    input({
      behavioral: beh("SUSPICIOUS", 50, "MEDIUM"),
      playbook: pb("INCONCLUSIVE", [...evidence].reverse()),
    }),
  );
  assert.deepEqual(a, b);
});

/* ---------- Recorded evidence from the live DeepSeek investigation ---------- */
test("recorded evidence from the live DeepSeek investigation correlates to MALICIOUS with explained conflicts", () => {
  const recorded = JSON.parse(
    readFileSync(
      new URL(
        "../evaluation/results/2026-11-30-live-agent-deepseek/summary.json",
        import.meta.url,
      ),
      "utf8",
    ),
  ) as {
    verdict: string;
    stages: { evidence: string[] }[];
  };
  // Provenance (evaluation/PROVENANCE.md):
  // - Playbook: RECORDED LIVE result, parsed unchanged from the run summary.
  // - Indicator: RECONSTRUCTED from the rule evidence the Playbook recorded.
  // - Behavioral AI: NOT RUN in that investigation, so no input is passed.
  const evidence = recorded.stages
    .flatMap((stage) => stage.evidence)
    .map((line) => /^(\S+) = (.*) \[(\w+)\] via (\S+)$/.exec(line)!)
    .map(([, key, value, observation, source]) =>
      ev(key, value, observation, source),
    );
  const result = assessRisk(
    input({
      indicator: ind(
        [
          "sender.reply_to_domain_mismatch",
          "MEDIUM",
          "example.com -> example.org",
        ],
        ["content.urgency_or_credentials", "MEDIUM", "URGENT"],
        [
          "url.visible_destination_mismatch",
          "HIGH",
          "mail.example.org -> example.com",
        ],
      ),
      playbook: pb(recorded.verdict, evidence),
      attachments: [{ fileName: "invoice.pdf", sha256: SHA }],
    }),
  );
  assert.deepEqual([result.verdict, result.level], ["MALICIOUS", "CRITICAL"]);
  assert.equal(result.engines.behavioral.stance, "NOT_RUN");
  assert(
    !result.evidence.some((item) => item.simulated),
    "recorded live evidence contains no simulated results",
  );
  assert.deepEqual(classes(result, "CONFIRMED_MALICIOUS"), [
    `file:${SHA}:reputation`,
  ]);
  assert(
    result.conflicts.some(
      (item) => item.type === "URL_REPUTATION" && item.resolved,
    ),
    "clean reputation vs deceptive link text is explained",
  );
  assert.equal(
    result.evidence.find((item) => item.key === "ip:8.8.8.8:reputation")!.class,
    "NEUTRAL",
    "LOW_RISK is neutral",
  );
  assert.equal(
    result.evidence.find((item) => item.key === "auth:dkim")!.class,
    "NEUTRAL",
    "verified absence is neutral, not a pass",
  );
});

/* ---------- Phase 5 review regressions ---------- */
const CONFIRMED_FILE = ev(
  `filerep:${SHA}`,
  "MALICIOUS",
  "MALICIOUS",
  "virustotal",
);

test("a single engine with verified malicious evidence is enough for MALICIOUS when the others did not run", () => {
  const result = assessRisk(
    input({
      behavioral: null,
      indicator: null,
      playbook: pb("MALICIOUS_PHISHING", [CONFIRMED_FILE]),
      attachments: [{ fileName: "invoice.pdf", sha256: SHA }],
    }),
  );
  assert.deepEqual([result.verdict, result.level], ["MALICIOUS", "CRITICAL"]);
  assert(result.score >= 90);
  assert.equal(result.engines.behavioral.stance, "NOT_RUN");
  assert.equal(result.engines.indicator.stance, "NOT_RUN");
  // Missing engines reduce completeness and confidence only.
  assert.notEqual(result.completeness.level, "COMPLETE");
  assert(result.completeness.score < 100);
  const full = assessRisk(
    input({
      behavioral: beh("PHISHING", 90),
      playbook: pb("MALICIOUS_PHISHING", [CONFIRMED_FILE]),
      attachments: [{ fileName: "invoice.pdf", sha256: SHA }],
    }),
  );
  assert(result.confidence.score < full.confidence.score);
  assert.equal(full.verdict, "MALICIOUS");
  const withNoFindings = assessRisk(
    input({
      indicator: ind(),
      playbook: pb("MALICIOUS_PHISHING", [CONFIRMED_FILE]),
      attachments: [{ fileName: "invoice.pdf", sha256: SHA }],
    }),
  );
  assert.equal(
    result.score,
    withNoFindings.score,
    "a missing engine changes completeness, not severity",
  );
});

test("confirmed evidence keeps MALICIOUS even when the only other engine says LEGITIMATE", () => {
  const result = assessRisk(
    input({
      behavioral: beh("LEGITIMATE", 3),
      indicator: null,
      playbook: pb("MALICIOUS_PHISHING", [CONFIRMED_FILE]),
      attachments: [{ fileName: "invoice.pdf", sha256: SHA }],
    }),
  );
  assert.deepEqual([result.verdict, result.level], ["MALICIOUS", "CRITICAL"]);
});

test("confidence is a heuristic rating that never reaches 100%", () => {
  const strongest = assessRisk(
    input({
      behavioral: beh("PHISHING", 100),
      indicator: ind(
        ["url.lookalike_or_punycode", "HIGH", "https://paypa1.example/login"],
        ["sender.reply_to_domain_mismatch", "MEDIUM", "a.example -> b.example"],
      ),
      playbook: pb("MALICIOUS_PHISHING", [
        CONFIRMED_FILE,
        ev(
          "urlrep:https://paypa1.example/login",
          "MALICIOUS",
          "MALICIOUS",
          "virustotal",
        ),
      ]),
      attachments: [{ fileName: "invoice.pdf", sha256: SHA }],
    }),
  );
  assert.equal(strongest.verdict, "MALICIOUS");
  assert(strongest.confidence.score <= CONFIDENCE_MAX);
  assert(strongest.confidence.score < 1);
  assert.equal(strongest.confidence.kind, "HEURISTIC_EVIDENCE_STRENGTH");
  assert.match(strongest.confidence.meaning, /not a calibrated probability/);
  assert(
    strongest.confidence.factors.some((factor) =>
      /not a probability/.test(factor),
    ),
  );
  assert.match(strongest.explanation[0], /heuristic, not a probability/);
});

test("engines that share the Indicator evidence earn less agreement credit than independent evidence", () => {
  const rules = ind(
    ["url.lookalike_or_punycode", "HIGH", "https://paypa1.example/login"],
    ["sender.display_address_mismatch", "HIGH", "PayPal <x@other.example>"],
  );
  // The Playbook only repeats the same rule findings.
  const shared = assessRisk(
    input({
      behavioral: beh("PHISHING", 85),
      indicator: rules,
      playbook: pb("MALICIOUS_PHISHING", [
        ev(
          "rule:url.lookalike_or_punycode:paypa1.example",
          "https://paypa1.example/login",
          "SUSPICIOUS",
          "local.indicator_engine",
        ),
      ]),
    }),
  );
  // The Playbook brings its own verified evidence (a DMARC failure from DNS).
  const independent = assessRisk(
    input({
      behavioral: beh("PHISHING", 85),
      indicator: rules,
      playbook: pb("MALICIOUS_PHISHING", [
        ev(
          "rule:url.lookalike_or_punycode:paypa1.example",
          "https://paypa1.example/login",
          "SUSPICIOUS",
          "local.indicator_engine",
        ),
        ev("authverify:dmarc", "FAIL", "SUSPICIOUS", "dns"),
      ]),
    }),
  );
  assert.equal(shared.verdict, independent.verdict);
  assert(shared.confidence.score < independent.confidence.score);
  assert(
    shared.confidence.factors.some((factor) =>
      /half credit for behavioral, playbook/.test(factor),
    ),
    shared.confidence.factors.join(" | "),
  );
  assert(
    independent.confidence.factors.some((factor) =>
      /half credit for behavioral\b/.test(factor),
    ),
    "the Behavioral AI always saw the Indicator findings",
  );
});

test("the score is a severity index, not a probability of phishing", () => {
  const result = assessRisk(input({ behavioral: beh("PHISHING", 80) }));
  assert.equal(result.scoreMeaning, SCORE_MEANING);
  assert.match(result.scoreMeaning, /severity/i);
  assert.match(result.scoreMeaning, /not a probability/i);
  assert.match(result.explanation[0], /risk severity \d+\/100/);
  // Severity follows the evidence, not a likelihood: adding a correlated
  // signal in a capped family does not move the score past the family cap.
  const one = assessRisk(
    input({
      indicator: ind(["content.urgency_or_credentials", "MEDIUM", "URGENT"]),
    }),
  );
  assert(one.score > 0 && one.score < 40);
});

test("the existing hybrid scoring is unchanged (backward compatibility)", () => {
  assert.equal(finalRiskScore(80, 20), 80);
  assert.equal(finalRiskScore(100, 40), 100);
  assert.equal(severityForScore(69), "MEDIUM");
  assert.equal(severityForScore(70), "HIGH");
});
