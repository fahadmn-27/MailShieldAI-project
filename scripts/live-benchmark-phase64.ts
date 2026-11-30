/*
 * Phase 6.4 live benchmark: ONE optimized investigation of the same
 * synthetic email as the recorded live baseline
 * (evaluation/results/2026-11-30-live-agent-deepseek), with the real
 * DeepSeek agent and the real security integrations (ANY.RUN inactive,
 * file upload disabled, URL submission as in the baseline).
 *
 * In a proxied environment, Node's fetch needs NODE_USE_ENV_PROXY=1.
 *
 *   NODE_USE_ENV_PROXY=1 LIVE_PLAYBOOK_EVAL=true node --require ./tests/node-user-shim.cjs \
 *     --conditions=react-server --import tsx scripts/live-benchmark-phase64.ts \
 *     --budget-usd 0.04 --out <dir> [--cap-check] [--behavioral]
 *
 * Safety:
 * - Every model call is refused before it is sent unless the spend so far
 *   plus that call's worst case (its request size at 2 characters per
 *   token, plus the full output limit, at peak cache-miss prices) fits the
 *   cap. --cap-check runs with a cap below one call's worst case to prove
 *   the refusal before anything is spent.
 * - The investigation runs once. Nothing is retried as a whole.
 * - --behavioral measures the Behavioral AI afterwards, only if its worst
 *   case (2 attempts at the full 6,000-token output limit) still fits.
 * - No request or response content is recorded beyond what the agent's
 *   own transcript holds; external requests are counted by host only.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { integrationConfig } from "../lib/playbook/integrations/config";
import {
  dohResolver,
  systemResolver,
} from "../lib/playbook/integrations/email-auth";
import { createLiveBackend } from "../lib/playbook/integrations/live-backend";
import {
  MemoryCache,
  MemoryRateLimiter,
  type LookupCache,
} from "../lib/playbook/integrations/infra";
import type { FetchLike } from "../lib/playbook/integrations/http";
import { PHISHING_PLAYBOOK } from "../lib/playbook/definition";
import { createAgentExecutors } from "../lib/playbook/agent/executor";
import { runInvestigationInMemory } from "../lib/playbook/agent/in-memory";
import { createAgentProvider } from "../lib/playbook/agent/providers/config";
import { BudgetedProvider } from "../lib/playbook/agent/budget";
import { AGENT_PROMPT_VERSION_OPTIMIZED } from "../lib/playbook/agent/prompt";
import { OPTIMIZED_TUNING } from "../lib/playbook/agent/tuning";
import type { StageExecutor } from "../lib/playbook/stages";
import { liveSyntheticEmail } from "../evaluation/live-synthetic-email";
import { ScriptedAnalystProvider } from "../lib/playbook/agent/providers/scripted";
import { mockBackend } from "../lib/playbook/tools/external";

const args = process.argv.slice(2);
const flag = (name: string) =>
  args.includes(`--${name}`) ? args[args.indexOf(`--${name}`) + 1] : undefined;
/**
 * --offline: the scripted reference policy and mock tools, no network and no
 * spend. Used by the test that proves partial results are persisted when a
 * run stops (--stop-at <stageId> forces a stop inside that stage).
 */
const offline = args.includes("--offline");
const stopAt = flag("stop-at");
if (!offline && process.env.LIVE_PLAYBOOK_EVAL !== "true") {
  console.error(
    "This spends model API credits. Set LIVE_PLAYBOOK_EVAL=true to confirm.",
  );
  process.exit(1);
}
if (process.env.ANYRUN_API_KEY) {
  console.error("ANY.RUN must stay inactive: unset ANYRUN_API_KEY.");
  process.exit(1);
}
const capCheck = args.includes("--cap-check");
const budgetUsd = Number(flag("budget-usd"));
/** The approved maximum additional spend for this benchmark. */
const APPROVED_MAX_USD = 0.06;
if (
  !Number.isFinite(budgetUsd) ||
  budgetUsd <= 0 ||
  budgetUsd > APPROVED_MAX_USD
) {
  console.error(
    `--budget-usd must be > 0 and at most the approved ${APPROVED_MAX_USD}.`,
  );
  process.exit(1);
}
const outDir = flag("out");
/** Conservative pre-call basis: every input token at the cache-miss price. */
const RATES = { input: 0.3, output: 1.2 };
/**
 * Official DeepSeek prices for deepseek-flash (DeepSeek-V4.1-Flash-1017), USD
 * per million tokens, verified by the project owner on 2026-11-30 at
 * https://api-docs.deepseek.com/quick_start/pricing/ . Used only to account
 * for the actual reported usage afterwards; budget enforcement before each
 * call stays at the peak cache-miss price for every input token.
 */
const OFFICIAL_PRICES = {
  source: "https://api-docs.deepseek.com/quick_start/pricing/",
  peak: { cacheHit: 0.006, cacheMiss: 0.3, output: 1.2 },
  offPeak: { cacheHit: 0.003, cacheMiss: 0.15, output: 0.6 },
  peakHoursUtc:
    "01:00-04:00 and 06:00-10:00, Monday-Friday (Chinese public holidays not modelled: a holiday would make the off-peak figure apply where peak is assumed)",
};
/** Peak: Monday-Friday, 01:00-04:00 or 06:00-10:00 UTC. */
function isPeak(at: Date) {
  const day = at.getUTCDay();
  const hour = at.getUTCHours();
  return (
    day >= 1 &&
    day <= 5 &&
    ((hour >= 1 && hour < 4) || (hour >= 6 && hour < 10))
  );
}
function callCostMicros(
  call: {
    inputTokens: number;
    cachedInputTokens: number;
    outputTokens: number;
  },
  prices: { cacheHit: number; cacheMiss: number; output: number },
) {
  const hits = Math.min(call.cachedInputTokens, call.inputTokens);
  return (
    (call.inputTokens - hits) * prices.cacheMiss +
    hits * prices.cacheHit +
    call.outputTokens * prices.output
  );
}

const AGENT_MAX_OUTPUT = 4000;
const BEHAVIORAL_MAX_OUTPUT = 6000;

/** DeepSeek account balance (free endpoint; the proxy adds the key). */
async function balance() {
  try {
    const response = await fetch("https://api.deepseek.com/user/balance", {
      headers: { Authorization: "Bearer proxy-injected" },
    });
    if (!response.ok) return { error: `HTTP ${response.status}` };
    const data = (await response.json()) as {
      is_available?: boolean;
      balance_infos?: { currency: string; total_balance: string }[];
    };
    return {
      available: data.is_available ?? null,
      balances: data.balance_infos?.map((item) => ({
        currency: item.currency,
        total: item.total_balance,
      })),
    };
  } catch {
    return { error: "UNREACHABLE" };
  }
}

const requests: Record<string, number> = {};
const countingFetch: FetchLike = (input, init) => {
  const host = new URL(input).host;
  requests[host] = (requests[host] ?? 0) + 1;
  return fetch(input, init);
};
/** Counts lookup-cache hits and misses (fresh cache: a cold start). */
const cacheStats = { hits: 0, misses: 0, writes: 0 };
const memory = new MemoryCache();
const cache: LookupCache = {
  get: async (service, key) => {
    const value = await memory.get(service, key);
    if (value) cacheStats.hits++;
    else cacheStats.misses++;
    return value;
  },
  set: async (service, key, value, ttl) => {
    cacheStats.writes++;
    return memory.set(service, key, value, ttl);
  },
};

const config = integrationConfig();
const cap = Math.round((capCheck ? 0.001 : budgetUsd) * 1_000_000);
const model = new BudgetedProvider(
  offline
    ? {
        provider: "scripted",
        model: "reference-policy-1",
        rates: RATES,
        startSession: (system, tools) =>
          new ScriptedAnalystProvider().startSession(system, tools),
      }
    : createAgentProvider(),
  cap,
  {
    maxOutputTokens: AGENT_MAX_OUTPUT,
    charsPerToken: 2,
  },
);
const backend = offline
  ? mockBackend()
  : createLiveBackend({
      config,
      cache,
      limiter: new MemoryRateLimiter(),
      userId: "live-agent-check",
      consent: { lookups: true, urlSubmission: true, fileUpload: false },
      fetchImpl: countingFetch,
      resolver:
        config.emailAuth.resolver === "doh"
          ? dohResolver(config.emailAuth.dohUrl, countingFetch)
          : systemResolver,
    });
const { context, body } = liveSyntheticEmail();

const balanceBefore = offline ? { offline: true } : await balance();
console.log(JSON.stringify({ step: "balance-before", balanceBefore }));

const stageMs: Record<string, number> = {};
const stageCalls: Record<string, number> = {};
const stageLog: Record<string, unknown>[] = [];
let verdictAtMs: number | null = null;
const started = performance.now();
const executors = createAgentExecutors(
  PHISHING_PLAYBOOK.stages,
  model,
  backend,
  { urlSubmission: true, fileUpload: false },
  OPTIMIZED_TUNING,
);
const timed: Record<string, StageExecutor> = Object.fromEntries(
  Object.entries(executors).map(([id, executor]) => [
    id,
    async (ctx) => {
      const callsBefore = model.calls;
      const usageBefore = {
        inputTokens: model.inputTokens,
        outputTokens: model.outputTokens,
        cachedInputTokens: model.cachedInputTokens,
      };
      const start = performance.now();
      const record = (status: string, extra: Record<string, unknown>) =>
        stageLog.push({
          stageId: id,
          status,
          durationMs: Math.round(performance.now() - start),
          modelCalls: model.calls - callsBefore,
          inputTokens: model.inputTokens - usageBefore.inputTokens,
          outputTokens: model.outputTokens - usageBefore.outputTokens,
          cachedInputTokens:
            model.cachedInputTokens - usageBefore.cachedInputTokens,
          ...extra,
        });
      try {
        if (stopAt === id) throw new Error("FORCED_STOP");
        const result = await executor(ctx);
        // Recorded as each stage finishes, so a run that stops part-way
        // still reports every completed stage.
        const output = result.output as {
          toolCalls?: {
            by?: string;
            tool: string;
            status: string;
            note?: string;
          }[];
          endReason?: string;
          decision?: string;
          classification?: string;
        };
        record("COMPLETED", {
          endReason: output.endReason ?? null,
          decision: output.decision ?? null,
          classification: output.classification ?? null,
          actionsRecorded: result.actions.length,
          evidence: result.evidence.length,
          rejected: (output.toolCalls ?? []).filter(
            (call) => call.status === "REJECTED",
          ).length,
          agentTools: (output.toolCalls ?? [])
            .filter(
              (call) =>
                !call.by &&
                !["record_action", "complete_stage"].includes(call.tool),
            )
            .map((call) => `${call.tool} -> ${call.status}`),
        });
        if (id === "verdict")
          verdictAtMs = Math.round(performance.now() - started);
        persistPartial();
        return result;
      } catch (error) {
        record("FAILED", {
          error: error instanceof Error ? error.message : "FAILED",
        });
        persistPartial();
        throw error;
      } finally {
        stageMs[id] = Math.round(performance.now() - start);
        stageCalls[id] = model.calls - callsBefore;
      }
    },
  ]),
);
/** Written after every stage, so a run that stops keeps what it measured. */
function persistPartial() {
  if (!outDir) return;
  mkdirSync(outDir, { recursive: true });
  writeFileSync(
    `${outDir}/partial.json`,
    `${JSON.stringify(
      {
        note: "Written after each stage; superseded by summary.json when the script completes.",
        elapsedMs: Math.round(performance.now() - started),
        timeToVerdictMs: verdictAtMs,
        modelCalls: model.calls,
        inputTokens: model.inputTokens,
        cachedInputTokens: model.cachedInputTokens,
        outputTokens: model.outputTokens,
        reasoningTokens: model.reasoningTokens,
        refusedCalls: model.refusedCalls,
        externalRequests: requests,
        lookupCache: cacheStats,
        stageLog,
        callLog: model.callLog,
      },
      null,
      2,
    )}\n`,
  );
}
let failure: string | null = null;
let result: Awaited<ReturnType<typeof runInvestigationInMemory>> | null = null;
try {
  result = await runInvestigationInMemory(context, timed);
} catch (error) {
  failure = error instanceof Error ? error.message : "FAILED";
}
const playbookMs = Math.round(performance.now() - started);
const playbookCostMicros = model.spentMicros;

/* ---------- Optional: Behavioral AI, only if its worst case fits ---------- */
let behavioral: Record<string, unknown> = { measured: false };
if (args.includes("--behavioral") && !capCheck) {
  const [{ createAnalysisProvider }, { runDeterministicChecks }, prompt] =
    await Promise.all([
      import("../lib/analysis/provider"),
      import("../lib/analysis/deterministic"),
      import("../lib/analysis/prompt"),
    ]);
  const email = {
    sender: context.email.sender,
    replyTo: context.email.replyTo,
    subject: context.email.subject,
    body,
    links: context.email.links,
    attachments: context.email.attachments.map((item) => ({
      fileName: item.fileName,
      mimeType: item.mimeType,
      sizeBytes: item.sizeBytes,
    })),
    headers: context.email.selectedHeaders,
  };
  const deterministic = runDeterministicChecks(email as never);
  const inputChars =
    prompt.EMAIL_SECURITY_PROMPT.length +
    JSON.stringify({ email, deterministic }).length +
    600;
  const worstMicros = Math.ceil(
    2 *
      ((inputChars / 2 + 200) * RATES.input +
        BEHAVIORAL_MAX_OUTPUT * RATES.output),
  );
  if (playbookCostMicros + worstMicros > cap)
    behavioral = {
      measured: false,
      reason: `Worst case $${(worstMicros / 1e6).toFixed(4)} does not fit the remaining cap.`,
    };
  else {
    const start = performance.now();
    try {
      const output = await createAnalysisProvider().analyze(
        email as never,
        deterministic,
      );
      const costMicros = Math.round(
        (output.inputTokens ?? 0) * RATES.input +
          (output.outputTokens ?? 0) * RATES.output,
      );
      behavioral = {
        measured: true,
        durationMs: Math.round(performance.now() - start),
        inputTokens: output.inputTokens,
        outputTokens: output.outputTokens,
        costUsd: costMicros / 1e6,
        classification: output.report.classification,
        worstCaseUsd: worstMicros / 1e6,
      };
    } catch (error) {
      behavioral = {
        measured: false,
        durationMs: Math.round(performance.now() - start),
        error: error instanceof Error ? error.message.slice(0, 120) : "FAILED",
        note: "A failed attempt may still be billed for input tokens; see the balance difference.",
      };
    }
  }
}

const balanceAfter = offline ? { offline: true } : await balance();
type Call = {
  by?: string;
  tool: string;
  args: unknown;
  status: string;
  reason?: string;
  note?: string;
  evidenceKeys: string[];
};
const stages = (result?.stages ?? []).map((stage) => {
  const output = stage.output as {
    toolCalls: Call[];
    endReason: string;
    decision: string;
    usage: {
      inputTokens: number;
      outputTokens: number;
      cachedInputTokens?: number;
    };
    agentViolations: string[];
  };
  return {
    stageId: stage.stageId,
    status: stage.status,
    endReason: output.endReason,
    durationMs: stageMs[stage.stageId] ?? null,
    modelCalls: stageCalls[stage.stageId] ?? null,
    usage: output.usage,
    prefetched: output.toolCalls
      .filter((call) => call.by === "SYSTEM")
      .map((call) => `${call.tool} -> ${call.status}`),
    agentTools: output.toolCalls
      .filter(
        (call) =>
          !call.by && !["record_action", "complete_stage"].includes(call.tool),
      )
      .map(
        (call) =>
          `${call.tool}(${JSON.stringify(call.args).slice(0, 200)}) -> ${call.status}${call.reason ? ` ${call.reason}` : ""}${call.note ? ` (${call.note})` : ""}`,
      ),
    rejected: output.toolCalls
      .filter((call) => call.status === "REJECTED")
      .map((call) => `${call.tool}: ${call.note}`),
    evidence: stage.evidence.map(
      (item) =>
        `${item.dedupKey} = ${item.value.slice(0, 160)} [${item.observation}] via ${item.source}`,
    ),
    gaps: stage.gaps.map(
      (gap) =>
        `${gap.actionId}:${gap.reason}${gap.mandatory ? "" : " (optional)"}`,
    ),
    actions: (stage.actions ?? []).map(
      (action) =>
        `${action.actionId}: ${action.outcome}${action.reason ? ` (${action.reason})` : ""}`,
    ),
    decision: output.decision,
  };
});
const summary = {
  kind: capCheck ? "cap-check" : "live-benchmark",
  model: `${model.provider}/${model.model}`,
  promptVersion: AGENT_PROMPT_VERSION_OPTIMIZED,
  tuning: OPTIMIZED_TUNING,
  cacheCondition:
    "cold: a fresh lookup cache, as in the recorded baseline; DeepSeek's provider prompt cache as reported",
  failure,
  budget: {
    capUsd: cap / 1e6,
    reserve:
      "worst case per call: request at 2 chars/token + 4,000 output tokens, peak prices",
    largestReserveUsd: model.largestReserveMicros / 1e6,
    refusedCalls: model.refusedCalls,
  },
  playbookDurationMs: playbookMs,
  timeToVerdictMs: verdictAtMs,
  modelCalls: model.calls,
  inputTokens: model.inputTokens,
  cachedInputTokens: model.cachedInputTokens,
  outputTokens: model.outputTokens,
  playbookCostUsdEstimated: playbookCostMicros / 1e6,
  reasoningTokens: model.reasoningTokens,
  reasoningChars: model.reasoningChars,
  costFromReportedUsage: {
    prices: OFFICIAL_PRICES,
    peakCalls: model.callLog.filter((call) => isPeak(new Date(call.at))).length,
    offPeakCalls: model.callLog.filter((call) => !isPeak(new Date(call.at)))
      .length,
    /** Each call at the official price of its own time period. */
    actualUsd: Number(
      (
        model.callLog.reduce(
          (total, call) =>
            total +
            callCostMicros(
              call,
              isPeak(new Date(call.at))
                ? OFFICIAL_PRICES.peak
                : OFFICIAL_PRICES.offPeak,
            ),
          0,
        ) / 1e6
      ).toFixed(6),
    ),
    /** Upper bound: every call at peak prices (cache hits at the hit price). */
    atPeakUsd: Number(
      (
        model.callLog.reduce(
          (total, call) => total + callCostMicros(call, OFFICIAL_PRICES.peak),
          0,
        ) / 1e6
      ).toFixed(6),
    ),
  },
  callLog: model.callLog,
  costBasis:
    "Estimated at peak cache-miss rates (0.30 in / 1.20 out USD per million tokens), cached tokens priced as uncached.",
  externalRequests: requests,
  lookupCache: cacheStats,
  verdict: result?.verdict ?? null,
  proposedVerdict: result?.proposedVerdict ?? null,
  securityGaps:
    result?.coverage.securityGaps.map(
      (gap) => `${gap.stageId}.${gap.actionId}:${gap.reason}`,
    ) ?? [],
  unknownEvidence: result?.coverage.unknownEvidence ?? [],
  actionsRecorded: stages.reduce((t, s) => t + s.actions.length, 0),
  rejectedCalls: stages.reduce((t, s) => t + s.rejected.length, 0),
  behavioral,
  stageLog,
  balanceBefore,
  balanceAfter,
  stages,
};
if (outDir) {
  mkdirSync(outDir, { recursive: true });
  writeFileSync(
    `${outDir}/summary.json`,
    `${JSON.stringify(summary, null, 2)}\n`,
  );
  const lines = [
    "# Live investigation (Phase 6.4 optimized): real agent model + real security integrations",
    "",
    `Model: ${summary.model} (prompt ${summary.promptVersion}, tuning optimized). External tools: live (VirusTotal, urlscan.io private, AbuseIPDB, IPinfo Lite, DNS). Attachment upload: disabled. ANY.RUN: inactive.`,
    "Same synthetic email as 2026-11-30-live-agent-deepseek (reserved example domains, 8.8.8.8, the EICAR test file named invoice.pdf).",
    "",
  ];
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
      stageSummary: string | null;
    };
    lines.push(`## ${stage.stageId}: ${stage.status}`, "");
    for (const turn of output.trace)
      if (turn.text) lines.push(`> ${turn.text.replace(/\n+/g, " ")}`);
    lines.push("", "Tool calls:");
    for (const call of output.toolCalls)
      lines.push(
        `- ${call.by ? "[SYSTEM prefetch] " : ""}\`${call.tool}(${JSON.stringify(call.args)})\` -> ${call.status}${call.reason ? ` (${call.reason})` : ""}${call.note ? ` (${call.note})` : ""}${call.evidenceKeys.length ? `; evidence: ${call.evidenceKeys.join(", ")}` : ""}`,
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
    `Verdict: ${summary.verdict} (proposed ${summary.proposedVerdict}). Failure: ${failure ?? "none"}.`,
  );
  writeFileSync(`${outDir}/transcript.md`, `${lines.join("\n")}\n`);
}
console.log(
  JSON.stringify(
    {
      step: "done",
      ...summary,
      stages: summary.stages.map((s) => ({
        stageId: s.stageId,
        status: s.status,
        durationMs: s.durationMs,
        modelCalls: s.modelCalls,
        usage: s.usage,
        rejected: s.rejected,
      })),
    },
    null,
    2,
  ),
);
