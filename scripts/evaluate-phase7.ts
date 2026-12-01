/*
 * Phase 7 free evaluation on the synthetic labeled dataset. No model API,
 * no security service, no network, no database.
 *
 *   npx tsx scripts/evaluate-phase7.ts                    # development set
 *   npx tsx scripts/evaluate-phase7.ts --split test --final   # held-out (logged)
 *
 * Engines (each reported separately):
 * - basic: metadata-only Basic Analysis, exactly as the automatic path runs
 *   it without lookup consent (no reputation lookups, no content).
 * - indicator: the Indicator Engine's deterministic rules on the full
 *   content, through the unified Risk Engine (indicator input only).
 * - scripted_pipeline (SIMULATED): the full seven-stage Playbook with the
 *   scripted reference policy (NOT an AI) and mock tools that know nothing
 *   (every reputation lookup UNKNOWN), plus the unified Risk Engine. It
 *   measures pipeline behaviour, not AI detection.
 * The Behavioral AI and the live AI agent need paid model calls and are not
 * evaluated here.
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { captureHeaders } from "../lib/headers-core";
import {
  analyzeMetadata,
  connectingIp,
  senderDomains,
  type BasicInput,
} from "../lib/basic/engine";
import { runDeterministicChecks } from "../lib/analysis/deterministic";
import { assessRisk, type RiskInput } from "../lib/risk/engine";
import { PHISHING_PLAYBOOK } from "../lib/playbook/definition";
import {
  createAgentExecutors,
  NO_SUBMISSION_CONSENT,
} from "../lib/playbook/agent/executor";
import { runInvestigationInMemory } from "../lib/playbook/agent/in-memory";
import { ScriptedAnalystProvider } from "../lib/playbook/agent/providers/scripted";
import { mockBackend } from "../lib/playbook/tools/external";
import type { DatasetEmail } from "../evaluation/phase7/kit";
import {
  binary,
  breakdown,
  confusion,
  familyWeighted,
  isNegative,
  isPhishing,
  isThreat,
  multiclass,
  secondary,
  targetCheck,
  type Prediction,
  type Row,
} from "../evaluation/phase7/metrics";

const args = process.argv.slice(2);
const split = args.includes("--split")
  ? args[args.indexOf("--split") + 1]
  : "dev";
/*
 * Splits:
 * - dev: the original Phase 7 development set.
 * - dev-supplement: the Phase 7b development supplement.
 * - dev-all: both development files (the tuning set from Phase 7b on).
 * - test: the original Phase 7 held-out set (observed once; --final, logged).
 * - final: the Phase 7b final set (untouched until its one run; --final, logged).
 */
const SOURCES: Record<string, { dir: string; file: string }[]> = {
  dev: [{ dir: "evaluation/datasets/phase7", file: "dev.json" }],
  "dev-supplement": [
    { dir: "evaluation/datasets/phase7b", file: "dev-supplement.json" },
  ],
  "dev-all": [
    { dir: "evaluation/datasets/phase7", file: "dev.json" },
    { dir: "evaluation/datasets/phase7b", file: "dev-supplement.json" },
  ],
  test: [{ dir: "evaluation/datasets/phase7", file: "test.json" }],
  final: [{ dir: "evaluation/datasets/phase7b", file: "final.json" }],
};
if (!SOURCES[split])
  throw new Error(`--split ${Object.keys(SOURCES).join("|")}`);
const isFinalRun = split === "test" || split === "final";
if (isFinalRun && !args.includes("--final")) {
  console.error(
    "Evaluation sets are evaluated only with --final, and every such run is logged. Use a development split while developing.",
  );
  process.exit(1);
}
const loaded = SOURCES[split].map(({ dir, file }) => {
  const text = readFileSync(`${dir}/${file}`, "utf8");
  const manifest = JSON.parse(readFileSync(`${dir}/manifest.json`, "utf8"));
  const hash = createHash("sha256").update(text).digest("hex");
  if (hash !== manifest.sha256[file])
    throw new Error(`${dir}/${file} does not match the manifest hash`);
  return { manifest, hash, emails: JSON.parse(text) as Email[] };
});
const manifest = {
  name: loaded.map((item) => item.manifest.name).join(" + "),
  warning: loaded[0].manifest.warning,
};
const fileHash = loaded.map((item) => item.hash).join("+");
const emails = loaded.flatMap((item) => item.emails);

/** Phase 7 emails, plus the optional thread and list headers of Phase 7b. */
type Email = Omit<DatasetEmail, "language" | "split"> & {
  split: string;
  language: string;
  inReplyTo?: string | null;
  references?: string | null;
  listId?: string | null;
};

function headersOf(email: Email) {
  return captureHeaders([
    ...(email.received
      ? [
          {
            name: "Received",
            value: `from ${email.received.fromHost} (${email.received.fromHost} [${email.received.ip}]) by mx.mailshield.test; ${email.date}`,
          },
        ]
      : []),
    ...(email.authenticationResults
      ? [{ name: "Authentication-Results", value: email.authenticationResults }]
      : []),
    ...(email.returnPath
      ? [{ name: "Return-Path", value: email.returnPath }]
      : []),
    { name: "From", value: email.from },
    ...(email.replyTo ? [{ name: "Reply-To", value: email.replyTo }] : []),
    { name: "To", value: email.to },
    { name: "Subject", value: email.subject },
    { name: "Date", value: email.date },
    // Phase 7b records model thread headers, so their capture is complete
    // (see threadHeaders in lib/analysis/signals.ts); Phase 7 records do not.
    ...("inReplyTo" in email ? [{ name: "MIME-Version", value: "1.0" }] : []),
    ...(email.inReplyTo
      ? [{ name: "In-Reply-To", value: email.inReplyTo }]
      : []),
    ...(email.references
      ? [{ name: "References", value: email.references }]
      : []),
    ...(email.listId ? [{ name: "List-Id", value: email.listId }] : []),
  ]);
}
const selectedHeaders = (email: Email) => ({
  authenticationResults: email.authenticationResults,
  messageId: `<${email.id}@dataset.test>`,
  returnPath: email.returnPath,
});

/** Basic Analysis exactly as the automatic path runs it without lookup consent. */
function basic(email: Email): Prediction {
  const rawHeaders = headersOf(email);
  const ip = connectingIp(rawHeaders);
  const domains = senderDomains({ sender: email.from, replyTo: email.replyTo });
  const results: BasicInput["lookups"]["results"] = [];
  const notConsented = (
    kind: BasicInput["lookups"]["results"][number]["kind"],
    target: string | null,
  ) =>
    results.push({
      kind,
      target,
      status: "NOT_PERFORMED",
      reason: "CONSENT_REQUIRED",
    });
  if (ip) notConsented("SENDER_IP", ip);
  if (domains.sender) notConsented("SENDER_DOMAIN", domains.sender);
  if (domains.replyTo && domains.replyTo !== domains.sender)
    notConsented("REPLY_TO_DOMAIN", domains.replyTo);
  if (ip) notConsented("SPF", null);
  const result = analyzeMetadata({
    sender: email.from,
    replyTo: email.replyTo,
    subject: email.subject,
    selectedHeaders: selectedHeaders(email),
    rawHeaders,
    lookups: { senderIp: ip, results },
  });
  return (
    {
      HIGH_RISK: "PHISHING",
      SUSPICIOUS: "SUSPICIOUS",
      LOW_RISK: "LEGITIMATE",
      INCONCLUSIVE: "INCONCLUSIVE",
    } as const
  )[result.classification];
}

const analysisEmail = (email: Email) => ({
  sender: email.from,
  replyTo: email.replyTo,
  subject: email.subject,
  body: email.body,
  links: email.links,
  attachments: email.attachments.map(({ fileName, mimeType, sizeBytes }) => ({
    fileName,
    mimeType,
    sizeBytes,
  })),
  headers: selectedHeaders(email),
  rawHeaders: headersOf(email),
});
const fromVerdict = (verdict: string): Prediction =>
  (
    ({
      MALICIOUS: "PHISHING",
      SUSPICIOUS: "SUSPICIOUS",
      SPAM_BULK: "SPAM_BULK",
      BENIGN: "LEGITIMATE",
      INCONCLUSIVE: "INCONCLUSIVE",
    }) as Record<string, Prediction>
  )[verdict] ?? "INCONCLUSIVE";

function indicatorInput(email: Email): RiskInput["indicator"] {
  const findings = runDeterministicChecks(
    analysisEmail(email) as never,
  ).findings;
  return {
    origin: "RECOMPUTED",
    findings: findings.map((item) => ({
      checkId: item.checkId,
      severity: item.severity,
      supportingValue: item.supportingValue,
    })),
  };
}

const lastAssessment: {
  indicator?: ReturnType<typeof assessRisk>;
  pipeline?: ReturnType<typeof assessRisk>;
} = {};

/** Indicator Engine through the unified Risk Engine (indicator input only). */
function indicator(email: Email): Prediction {
  const assessment = assessRisk({
    coverage: "CONTENT_ANALYZED",
    behavioral: null,
    indicator: indicatorInput(email),
    playbook: null,
    attachments: email.attachments.map((item) => ({
      fileName: item.fileName,
      sha256: item.sha256,
    })),
  });
  lastAssessment.indicator = assessment;
  return fromVerdict(assessment.verdict);
}

/** SIMULATED: scripted reference policy + knowledge-free mock tools, then the unified Risk Engine. */
async function scriptedPipeline(
  email: Email,
): Promise<{ playbook: string; unified: Prediction }> {
  const headers = headersOf(email);
  const raw = Buffer.from(
    [
      ...headers.headers.map((h) => `${h.name}: ${h.value}`),
      "MIME-Version: 1.0",
      "Content-Type: text/plain; charset=utf-8",
      "",
      email.body,
    ].join("\r\n"),
  );
  const result = await runInvestigationInMemory(
    {
      playbook: PHISHING_PLAYBOOK,
      email: {
        id: email.id,
        source: "EML_UPLOAD",
        sender: email.from,
        replyTo: email.replyTo,
        recipients: { to: [email.to] },
        subject: email.subject,
        receivedAt: new Date(email.date),
        plainTextBody: email.body,
        links: email.links,
        attachments: email.attachments.map((item) => ({
          ...item,
          md5: null,
          gmailAttachmentId: null,
        })),
        selectedHeaders: selectedHeaders(email),
        rawHeaders: headers,
      },
      loadRaw: async () => ({
        available: true,
        source: "EML_UPLOAD",
        sha256: createHash("sha256").update(raw).digest("hex"),
        headers,
        bytes: raw,
      }),
      findSimilarMessages: async () => [],
    },
    createAgentExecutors(
      PHISHING_PLAYBOOK.stages,
      new ScriptedAnalystProvider(),
      mockBackend({}),
      NO_SUBMISSION_CONSENT,
    ),
  );
  const assessment = assessRisk({
    coverage: "CONTENT_ANALYZED",
    behavioral: null,
    indicator: indicatorInput(email),
    playbook: {
      runId: email.id,
      status: "COMPLETED",
      verdict: result.verdict,
      confidence: null,
      evidence: result.stages.flatMap((stage) =>
        stage.evidence.map((item) => ({
          dedupKey: item.dedupKey,
          kind: item.kind,
          value: item.value,
          observation: item.observation,
          source: item.source ?? "unknown",
          simulated: true,
        })),
      ),
      securityGaps: result.coverage.securityGaps.map(
        (gap) => `${gap.stageId}.${gap.actionId}:${gap.reason}`,
      ),
      unknownEvidence: result.coverage.unknownEvidence,
      documentationGaps: result.coverage.documentationGaps.map(
        (gap) => `${gap.stageId}.${gap.actionId}:${gap.reason}`,
      ),
    },
    attachments: email.attachments.map((item) => ({
      fileName: item.fileName,
      sha256: item.sha256,
    })),
  });
  lastAssessment.pipeline = assessment;
  return { playbook: result.verdict, unified: fromVerdict(assessment.verdict) };
}

function report(rows: Row[]) {
  const primary = binary(rows, isPhishing, isNegative);
  return {
    primaryBinary: {
      definition:
        "positive = PHISHING; negative = LEGITIMATE + SPAM_BULK; detected = MALICIOUS or SUSPICIOUS predicted; INCONCLUSIVE = abstention (strict: not detected)",
      ...primary,
      targets: targetCheck(primary),
    },
    secondaryBinary: {
      definition:
        "positive = PHISHING + SUSPICIOUS; negative = LEGITIMATE + SPAM_BULK",
      ...binary(rows, isThreat, isNegative),
    },
    secondary: secondary(rows),
    multiclass: multiclass(rows),
    confusion: confusion(rows),
    familyWeighted: familyWeighted(rows),
    byLanguage: breakdown(rows, (row) => [row.email.language]),
    byTechnique: breakdown(rows, (row) => row.email.techniques),
  };
}

const debugId = args.includes("--debug")
  ? args[args.indexOf("--debug") + 1]
  : null;
if (debugId) {
  const email = emails.find((item) => item.id === debugId);
  if (!email) throw new Error(`No ${debugId} in ${split}`);
  const show = (name: string, assessment: ReturnType<typeof assessRisk>) =>
    console.log(
      `${name}: ${assessment.verdict} score=${assessment.score}\n  ${assessment.evidence
        .filter((item) => item.class !== "NEUTRAL")
        .map(
          (item) =>
            `${item.key} ${item.class} w=${item.weight} sim=${item.simulated}`,
        )
        .join("\n  ")}`,
    );
  void indicator(email);
  show("indicator only", lastAssessment.indicator!);
  await scriptedPipeline(email);
  show("with scripted playbook", lastAssessment.pipeline!);
  process.exit(0);
}
const started = Date.now();
const rows: Record<string, Row[]> = {
  basic: [],
  indicator: [],
  scripted_pipeline_unified: [],
};
const playbookVerdicts: Record<string, number> = {};
for (const email of emails) {
  rows.basic.push({ email, prediction: basic(email) });
  rows.indicator.push({ email, prediction: indicator(email) });
  const pipeline = await scriptedPipeline(email);
  playbookVerdicts[pipeline.playbook] =
    (playbookVerdicts[pipeline.playbook] ?? 0) + 1;
  rows.scripted_pipeline_unified.push({ email, prediction: pipeline.unified });
}
let commit = "unknown";
try {
  commit = execFileSync("git", ["rev-parse", "HEAD"], {
    encoding: "utf8",
  }).trim();
} catch {
  /* not a git checkout */
}
const output = {
  dataset: manifest.name,
  split,
  emails: emails.length,
  datasetSha256: fileHash,
  commit,
  generatedAt: new Date().toISOString(),
  tier: {
    basic: "AUTOMATED (real engine code, no external calls)",
    indicator: "AUTOMATED (real engine code, no external calls)",
    scripted_pipeline_unified:
      "SIMULATED (scripted reference policy, not an AI; mock tools with no threat intelligence)",
  },
  warning: manifest.warning,
  durationMs: Date.now() - started,
  scriptedPlaybookVerdicts: playbookVerdicts,
  engines: Object.fromEntries(
    Object.entries(rows).map(([engine, list]) => [engine, report(list)]),
  ),
  predictions: emails.map((email, index) => ({
    id: email.id,
    label: email.label,
    family: email.family,
    language: email.language,
    basic: rows.basic[index].prediction,
    indicator: rows.indicator[index].prediction,
    scripted_pipeline_unified: rows.scripted_pipeline_unified[index].prediction,
  })),
};
if (!isFinalRun) {
  mkdirSync("evaluation/benchmarks/phase7", { recursive: true });
  writeFileSync(
    `evaluation/benchmarks/phase7/${split === "dev" ? "dev" : split}-free-engines.json`,
    `${JSON.stringify(output, null, 2)}\n`,
  );
} else {
  const dir = `evaluation/results/${new Date().toISOString().slice(0, 10)}-${split === "test" ? "phase7-heldout" : "phase7b-final"}-free-engines`;
  if (existsSync(`${dir}/results.json`))
    throw new Error(
      `${dir}/results.json exists; historical results are never overwritten`,
    );
  mkdirSync(dir, { recursive: true });
  writeFileSync(`${dir}/results.json`, `${JSON.stringify(output, null, 2)}\n`);
  // Append-only record of every held-out evaluation.
  appendFileSync(
    split === "test"
      ? "evaluation/results/phase7-heldout-runs.jsonl"
      : "evaluation/results/phase7b-final-runs.jsonl",
    `${JSON.stringify({ at: output.generatedAt, commit, datasetSha256: fileHash, engines: Object.keys(rows), output: `${dir}/results.json` })}\n`,
  );
}
const summary = Object.fromEntries(
  Object.entries(output.engines).map(([engine, result]) => [
    engine,
    {
      ...Object.fromEntries(
        [
          "accuracy",
          "precision",
          "recall",
          "f1",
          "falsePositiveRate",
          "falseNegativeRate",
          "abstentionRate",
        ].map((k) => [k, (result.primaryBinary as Record<string, unknown>)[k]]),
      ),
      targets: result.primaryBinary.targets,
      suspiciousWarningRate: result.secondary.suspiciousWarningRate,
      ambiguousAcceptableRate: result.secondary.ambiguousAcceptableRate,
      macroF1: result.multiclass.macroF1,
      familyWeighted: result.familyWeighted,
      byLanguage: result.byLanguage,
    },
  ]),
);
console.log(
  JSON.stringify(
    {
      split,
      emails: emails.length,
      durationMs: output.durationMs,
      scriptedPlaybookVerdicts: playbookVerdicts,
      summary,
    },
    null,
    2,
  ),
);
