/*
 * One complete investigation driven by the real Playbook Agent model with
 * the real external security integrations, on a synthetic phishing email
 * that contains only harmless test indicators (reserved example domains,
 * 8.8.8.8, and the EICAR test file). Attachment upload stays disabled.
 *
 *   LIVE_PLAYBOOK_EVAL=true npx tsx scripts/live-agent-investigation.ts --budget-usd 0.10 --out <dir>
 *
 * The model is wrapped in a hard budget cap: a model call is refused before
 * it is made if the spend so far plus a per-call reserve would exceed it.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { integrationConfig } from "../lib/playbook/integrations/config";
import {
  dohResolver,
  systemResolver,
} from "../lib/playbook/integrations/email-auth";
import { createLiveBackend } from "../lib/playbook/integrations/live-backend";
import {
  MemoryCache,
  MemoryRateLimiter,
} from "../lib/playbook/integrations/infra";
import type { FetchLike } from "../lib/playbook/integrations/http";
import { PHISHING_PLAYBOOK } from "../lib/playbook/definition";
import { createAgentExecutors } from "../lib/playbook/agent/executor";
import { runInvestigationInMemory } from "../lib/playbook/agent/in-memory";
import { createAgentProvider } from "../lib/playbook/agent/providers/config";
import { BudgetedProvider } from "../lib/playbook/agent/budget";
import { AGENT_PROMPT_VERSION } from "../lib/playbook/agent/prompt";
import { liveSyntheticEmail } from "../evaluation/live-synthetic-email";

const args = process.argv.slice(2);
const flag = (name: string) =>
  args.includes(`--${name}`) ? args[args.indexOf(`--${name}`) + 1] : undefined;
if (process.env.LIVE_PLAYBOOK_EVAL !== "true") {
  console.error(
    "This spends model API credits. Set LIVE_PLAYBOOK_EVAL=true to confirm.",
  );
  process.exit(1);
}
const budgetUsd = Number(flag("budget-usd"));
if (!Number.isFinite(budgetUsd) || budgetUsd <= 0) {
  console.error("--budget-usd <maximum dollars> is required.");
  process.exit(1);
}
const outDir = flag("out") ?? ".";
mkdirSync(outDir, { recursive: true });

// Count every external request by host (no request contents are recorded).
const requests: Record<string, number> = {};
const countingFetch: FetchLike = (input, init) => {
  const host = new URL(input).host;
  requests[host] = (requests[host] ?? 0) + 1;
  return fetch(input, init);
};

const config = integrationConfig();
const model = new BudgetedProvider(
  createAgentProvider(),
  Math.round(budgetUsd * 1_000_000),
  20_000,
);
const backend = createLiveBackend({
  config,
  cache: new MemoryCache(),
  limiter: new MemoryRateLimiter(),
  userId: "live-agent-check",
  consent: { lookups: true, urlSubmission: true, fileUpload: false },
  fetchImpl: countingFetch,
  resolver:
    config.emailAuth.resolver === "doh"
      ? dohResolver(config.emailAuth.dohUrl, countingFetch)
      : systemResolver,
});

const { context: syntheticContext } = liveSyntheticEmail();

const started = Date.now();
let failure: string | null = null;
let result: Awaited<ReturnType<typeof runInvestigationInMemory>> | null = null;
try {
  result = await runInvestigationInMemory(
    syntheticContext,
    createAgentExecutors(PHISHING_PLAYBOOK.stages, model, backend, {
      urlSubmission: true,
      fileUpload: false,
    }),
  );
} catch (error) {
  failure = error instanceof Error ? error.message : "FAILED";
}
const durationMs = Date.now() - started;

type Call = {
  tool: string;
  args: unknown;
  status: string;
  reason?: string;
  note?: string;
  evidenceKeys: string[];
};
const lines = [
  "# Live investigation: real agent model + real security integrations",
  "",
  `Model: ${model.provider}/${model.model} (prompt ${AGENT_PROMPT_VERSION}). External tools: live (VirusTotal, urlscan.io private, AbuseIPDB, IPinfo Lite, DNS). Attachment upload: disabled.`,
  "Synthetic phishing email with harmless test indicators only (reserved example domains, 8.8.8.8, the EICAR test file named invoice.pdf).",
  "",
];
const summary = {
  model: `${model.provider}/${model.model}`,
  promptVersion: AGENT_PROMPT_VERSION,
  failure,
  durationMs,
  modelCalls: model.calls,
  inputTokens: model.inputTokens,
  outputTokens: model.outputTokens,
  costUsd: model.spentMicros / 1_000_000,
  budgetUsd,
  externalRequests: requests,
  verdict: result?.verdict ?? null,
  proposedVerdict: result?.proposedVerdict ?? null,
  securityGaps:
    result?.coverage.securityGaps.map(
      (gap) => `${gap.stageId}.${gap.actionId}:${gap.reason}`,
    ) ?? [],
  unknownEvidence: result?.coverage.unknownEvidence ?? [],
  stages: [] as unknown[],
};
for (const stage of result?.stages ?? []) {
  const output = stage.output as {
    toolCalls: Call[];
    trace: { text: string }[];
    actionAssessments?: Record<
      string,
      { assessment: string; evidenceRefs: string[] }
    >;
    decision: string;
    nextStepRationale: string | null;
    agentViolations: string[];
    endReason: string;
    usage: { inputTokens: number; outputTokens: number };
  };
  const rejected = output.toolCalls.filter(
    (call) => call.status === "REJECTED",
  );
  summary.stages.push({
    stageId: stage.stageId,
    status: stage.status,
    endReason: output.endReason,
    toolsSelected: output.toolCalls
      .filter(
        (call) => !["record_action", "complete_stage"].includes(call.tool),
      )
      .map(
        (call) =>
          `${call.tool}(${JSON.stringify(call.args)}) -> ${call.status}${call.reason ? ` ${call.reason}` : ""}`,
      ),
    rejected: rejected.map((call) => `${call.tool}: ${call.note}`),
    evidence: stage.evidence.map(
      (item) =>
        `${item.dedupKey} = ${item.value} [${item.observation}] via ${item.source}`,
    ),
    gaps: stage.gaps.map(
      (gap) =>
        `${gap.actionId}:${gap.reason}${gap.mandatory ? "" : " (optional)"}`,
    ),
    decision: output.decision,
    usage: output.usage,
  });
  lines.push(`## ${stage.stageId}: ${stage.status}`, "");
  for (const turn of output.trace)
    if (turn.text) lines.push(`> ${turn.text.replace(/\n+/g, " ")}`);
  lines.push("", "Tool calls:");
  for (const call of output.toolCalls)
    lines.push(
      `- \`${call.tool}(${JSON.stringify(call.args)})\` -> ${call.status}${call.reason ? ` (${call.reason})` : ""}${call.note ? ` (${call.note})` : ""}${call.evidenceKeys.length ? `; evidence: ${call.evidenceKeys.join(", ")}` : ""}`,
    );
  lines.push("", "Actions:");
  for (const action of stage.actions ?? []) {
    const assessment = output.actionAssessments?.[action.actionId];
    lines.push(
      `- **${action.actionId}**: ${action.outcome}${action.reason ? ` (${action.reason})` : ""}${assessment ? `, ${assessment.assessment}` : ""}. ${action.summary}${assessment?.evidenceRefs.length ? ` Cites: ${assessment.evidenceRefs.join(", ")}` : ""}`,
    );
  }
  lines.push(
    "",
    `Decision: ${output.decision}. ${output.nextStepRationale ?? ""}`,
    "",
  );
}
lines.push(
  "## Result",
  "",
  "```json",
  JSON.stringify({ ...summary, stages: undefined }, null, 2),
  "```",
);
writeFileSync(`${outDir}/summary.json`, JSON.stringify(summary, null, 2));
writeFileSync(`${outDir}/transcript.md`, lines.join("\n"));
console.log(JSON.stringify({ ...summary, stages: undefined }));
