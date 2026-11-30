/*
 * Phase 6.4 performance benchmark: baseline vs optimized Playbook Agent on
 * identical scenarios. Free and offline: no model API, no security service,
 * no database, no network.
 *
 *   npm run benchmark:performance
 *
 * What is real and what is simulated:
 * - The agent loop, tools, guardrails, verdict guard, evidence, and audit
 *   records are the production code, run in memory on the 11 synthetic
 *   evaluation scenarios.
 * - The "model" is the scripted reference policy (not an AI). Each call is
 *   measured by the size of the request a Chat Completions provider would
 *   receive (system prompt, tool schemas, conversation), converted to
 *   estimated tokens. Model latency is simulated with a model calibrated to
 *   the recorded live DeepSeek investigation.
 * - Security tools are the labelled mock backend with simulated latency.
 * - Cache effectiveness uses the real live backend and its real lookup
 *   cache against a local fake HTTP layer (no network).
 * Results are written to evaluation/benchmarks/phase6.4/.
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { PHISHING_PLAYBOOK } from "../lib/playbook/definition";
import {
  createAgentExecutors,
  NO_SUBMISSION_CONSENT,
} from "../lib/playbook/agent/executor";
import { runInvestigationInMemory } from "../lib/playbook/agent/in-memory";
import { ScriptedAnalystProvider } from "../lib/playbook/agent/providers/scripted";
import type {
  AgentModelProvider,
  AgentSession,
  AgentToolSpec,
} from "../lib/playbook/agent/model";
import {
  BASELINE_TUNING,
  OPTIMIZED_TUNING,
  type AgentTuning,
} from "../lib/playbook/agent/tuning";
import type { ExternalToolBackend } from "../lib/playbook/tools/external";
import type { StageExecutor } from "../lib/playbook/stages";
import { createLiveBackend } from "../lib/playbook/integrations/live-backend";
import { integrationConfig } from "../lib/playbook/integrations/config";
import {
  MemoryCache,
  MemoryRateLimiter,
} from "../lib/playbook/integrations/infra";
import { analyzeMetadata } from "../lib/basic/engine";
import {
  SCENARIOS,
  scenarioBackend,
  scenarioContext,
} from "../evaluation/playbook-scenarios";

/* ---------- Assumptions (all stated in the report) ---------- */

/** Characters per token for JSON-heavy prompts (estimate). */
const CHARS_PER_TOKEN = 3.5;
/** USD per million tokens: the same peak cache-miss basis as the recorded runs. */
const RATES = { input: 0.3, output: 1.2 };
/**
 * Simulated model latency per call, calibrated so the recorded live run
 * (40 calls, 195,921 input and 16,067 output tokens) gives ~108 s of model
 * time, plus ~9 s of tool time = its recorded 116.5 s.
 */
const MODEL_LATENCY = {
  baseMs: 1000,
  perOutputTokenMs: 4,
  perInputTokenMs: 0.02,
};
/** Simulated external tool latency (ms per call). */
const TOOL_LATENCY_MS: Record<string, number> = {
  verifyAuthentication: 400,
  lookupIp: 700,
  lookupDomain: 500,
  checkUrl: 2500,
  lookupHash: 800,
  submitSandbox: 0,
};
/** Simulated time is compressed by this factor while running. */
const TIME_SCALE = Number(process.env.BENCHMARK_TIME_SCALE || 0.05);
const sleep = (ms: number) =>
  new Promise((resolve) => setTimeout(resolve, Math.max(0, ms * TIME_SCALE)));

/* ---------- Measuring provider ---------- */

type CallMeasure = {
  stage: string;
  inputTokens: number;
  outputTokens: number;
  /** Input tokens that repeat an earlier request's prefix (prompt-cacheable). */
  cacheableTokens: number;
  latencyMs: number;
};

class MeasuringProvider implements AgentModelProvider {
  readonly provider = "scripted";
  readonly model = "reference-policy-1";
  readonly rates = { input: 0, output: 0 };
  calls: CallMeasure[] = [];
  stage = "";
  private systemSeen = false;
  constructor(private inner: AgentModelProvider) {}
  startSession(system: string, tools: AgentToolSpec[]): AgentSession {
    const session = this.inner.startSession(system, tools);
    const toolChars = JSON.stringify(
      tools.map((tool) => ({
        type: "function",
        function: {
          name: tool.name,
          description: tool.description,
          parameters: tool.inputSchema,
        },
      })),
    ).length;
    // Characters already sent in this conversation (an identical prefix).
    let history = system.length + toolChars;
    let previous = 0;
    return {
      next: async (input) => {
        const added =
          (input.userText?.length ?? 0) +
          (input.toolResults ?? []).reduce(
            (total, item) => total + item.content.length + 40,
            0,
          );
        const request = history + added;
        const started = performance.now();
        const step = await session.next(input);
        const output =
          step.text.length +
          JSON.stringify(
            step.toolCalls.map((call) => ({
              id: call.id,
              type: "function",
              function: {
                name: call.name,
                arguments: JSON.stringify(call.args),
              },
            })),
          ).length;
        const inputTokens = Math.ceil(request / CHARS_PER_TOKEN);
        const outputTokens = Math.ceil(output / CHARS_PER_TOKEN);
        // Cacheable prefix: the previous request and reply of this
        // conversation, or (first call) the shared system prompt once seen.
        const cacheableChars = previous
          ? history
          : this.systemSeen
            ? system.length
            : 0;
        this.systemSeen = true;
        const latencyMs =
          MODEL_LATENCY.baseMs +
          outputTokens * MODEL_LATENCY.perOutputTokenMs +
          inputTokens * MODEL_LATENCY.perInputTokenMs;
        await sleep(latencyMs - (performance.now() - started) / TIME_SCALE);
        this.calls.push({
          stage: this.stage,
          inputTokens,
          outputTokens,
          cacheableTokens: Math.ceil(cacheableChars / CHARS_PER_TOKEN),
          latencyMs,
        });
        previous = request;
        history = request + output;
        return { ...step, usage: { inputTokens, outputTokens } };
      },
    };
  }
}

/** Mock backend with simulated latency and a per-service call counter. */
function timedBackend(inner: ExternalToolBackend) {
  const counts: Record<string, number> = {};
  const wrap =
    <A extends unknown[], R>(name: string, call: (...args: A) => Promise<R>) =>
    async (...args: A) => {
      counts[name] = (counts[name] ?? 0) + 1;
      await sleep(TOOL_LATENCY_MS[name] ?? 0);
      return call(...args);
    };
  const backend: ExternalToolBackend = {
    mode: inner.mode,
    verifyAuthentication: wrap("verifyAuthentication", (input) =>
      inner.verifyAuthentication(input),
    ),
    lookupIp: wrap("lookupIp", (ip: string) => inner.lookupIp(ip)),
    checkUrl: wrap("checkUrl", (url: string, options) =>
      inner.checkUrl(url, options),
    ),
    lookupHash: wrap("lookupHash", (sha: string) => inner.lookupHash(sha)),
    submitSandbox: wrap("submitSandbox", (input, options) =>
      inner.submitSandbox(input, options),
    ),
  };
  return { backend, counts };
}

/* ---------- One investigation ---------- */

type ToolCall = {
  by?: string;
  tool: string;
  status: string;
  note?: string;
};

async function investigate(
  scenario: (typeof SCENARIOS)[number],
  tuning: AgentTuning,
) {
  const provider = new MeasuringProvider(new ScriptedAnalystProvider());
  const { backend, counts } = timedBackend(scenarioBackend(scenario));
  const executors = createAgentExecutors(
    PHISHING_PLAYBOOK.stages,
    provider,
    backend,
    NO_SUBMISSION_CONSENT,
    tuning,
  );
  const stageTimes: Record<string, number> = {};
  let verdictAtMs = 0;
  const startedAt = performance.now();
  const timed: Record<string, StageExecutor> = Object.fromEntries(
    Object.entries(executors).map(([id, executor]) => [
      id,
      async (context) => {
        provider.stage = id;
        const start = performance.now();
        const result = await executor(context);
        stageTimes[id] = (performance.now() - start) / TIME_SCALE;
        if (id === "verdict")
          verdictAtMs = (performance.now() - startedAt) / TIME_SCALE;
        return result;
      },
    ]),
  );
  const result = await runInvestigationInMemory(
    scenarioContext(scenario),
    timed,
  );
  const totalMs = (performance.now() - startedAt) / TIME_SCALE;
  const calls = result.stages.flatMap(
    (stage) => (stage.output as { toolCalls?: ToolCall[] }).toolCalls ?? [],
  );
  const inputTokens = provider.calls.reduce((t, c) => t + c.inputTokens, 0);
  const outputTokens = provider.calls.reduce((t, c) => t + c.outputTokens, 0);
  const cacheable = provider.calls.reduce((t, c) => t + c.cacheableTokens, 0);
  return {
    scenario: scenario.id,
    tuning: tuning.name,
    verdict: result.verdict,
    correct: scenario.expected.includes(result.verdict),
    durationMs: Math.round(totalMs),
    timeToVerdictMs: Math.round(verdictAtMs),
    stageMs: Object.fromEntries(
      Object.entries(stageTimes).map(([id, ms]) => [id, Math.round(ms)]),
    ),
    modelCalls: provider.calls.length,
    modelCallsByStage: Object.fromEntries(
      PHISHING_PLAYBOOK.stages.map((stage) => [
        stage.id,
        provider.calls.filter((call) => call.stage === stage.id).length,
      ]),
    ),
    inputTokens,
    outputTokens,
    cacheableInputShare: inputTokens ? cacheable / inputTokens : 0,
    costUsd: (inputTokens * RATES.input + outputTokens * RATES.output) / 1e6,
    externalCalls: Object.values(counts).reduce((t, n) => t + n, 0),
    externalCallsByService: counts,
    localToolCalls: calls.filter(
      (call) =>
        ![
          "record_action",
          "complete_stage",
          "submit_verdict",
          "propose_actions",
          "write_report",
        ].includes(call.tool) && !(call.tool in TOOL_SERVICE),
    ).length,
    prefetchedCalls: calls.filter((call) => call.by === "SYSTEM").length,
    reusedCalls: calls.filter((call) => call.note === "REUSED_PRECOLLECTED")
      .length,
    rejectedCalls: calls.filter((call) => call.status === "REJECTED").length,
    actionsRecorded: result.stages.reduce(
      (t, stage) => t + (stage.actions?.length ?? 0),
      0,
    ),
    evidenceKeys: [
      ...new Set(
        result.stages.flatMap((stage) =>
          stage.evidence.map((item) => item.dedupKey),
        ),
      ),
    ].sort(),
    mandatoryGaps: result.mandatoryGaps.length,
  };
}

const TOOL_SERVICE: Record<string, string> = {
  verify_email_authentication: "verifyAuthentication",
  lookup_ip_reputation: "lookupIp",
  check_url_reputation: "checkUrl",
  lookup_file_hash: "lookupHash",
  submit_to_sandbox: "submitSandbox",
};

/* ---------- Cache effectiveness (real live backend, fake HTTP) ---------- */

async function cacheEffectiveness() {
  const requests: string[] = [];
  const fetchImpl = async (input: string) => {
    requests.push(new URL(input).host);
    const json = input.includes("abuseipdb")
      ? {
          data: {
            ipAddress: "203.0.113.7",
            abuseConfidenceScore: 0,
            totalReports: 0,
            countryCode: "US",
            isTor: false,
          },
        }
      : input.includes("ipinfo")
        ? { asn: "AS64500", country_code: "US" }
        : input.includes("virustotal")
          ? {
              data: {
                attributes: {
                  last_analysis_stats: {
                    malicious: 0,
                    suspicious: 0,
                    harmless: 60,
                    undetected: 10,
                  },
                },
              },
            }
          : null;
    return new Response(json ? JSON.stringify(json) : "", {
      status: json ? 200 : 404,
    });
  };
  let now = Date.now();
  const cache = new MemoryCache(() => now);
  const backend = createLiveBackend({
    config: integrationConfig({
      VIRUSTOTAL_API_KEY: "benchmark-not-a-key",
      ABUSEIPDB_API_KEY: "benchmark-not-a-key",
      IPINFO_TOKEN: "benchmark-not-a-key",
    }),
    cache,
    limiter: new MemoryRateLimiter(),
    consent: { lookups: true, urlSubmission: false, fileUpload: false },
    userId: "benchmark",
    fetchImpl: fetchImpl as never,
    resolver: async () => ({ Status: 0, Answer: [] }),
    sleep: async () => {},
  });
  const scenario = SCENARIOS.find((item) => item.id === "multiple_indicators")!;
  const run = async () => {
    const before = requests.length;
    const result = await runInvestigationInMemory(
      scenarioContext(scenario),
      createAgentExecutors(
        PHISHING_PLAYBOOK.stages,
        new ScriptedAnalystProvider(),
        backend,
        NO_SUBMISSION_CONSENT,
        OPTIMIZED_TUNING,
      ),
    );
    return { httpRequests: requests.length - before, verdict: result.verdict };
  };
  const first = await run();
  const second = await run();
  now += 25 * 3_600_000; // past the 24 h IP TTL, within the 7-day file TTL
  const afterExpiry = await run();
  return {
    scenario: scenario.id,
    firstInvestigation: first,
    repeatWithinFreshness: second,
    repeatAfter25Hours: afterExpiry,
    ttls: "IP and domain 24 h, URL 6 h, file hash 7 days, not-found 1 h (TI_CACHE_* settings)",
  };
}

/* ---------- Basic Analysis critical path ---------- */

function basicAnalysis() {
  const input = {
    sender: '"PayPal Support" <alerts@paypa1-security.example>',
    replyTo: "collect@other-domain.example",
    subject: "URGENT: verify your password now",
    selectedHeaders: {
      authenticationResults: "mx.google.com; spf=fail; dkim=fail; dmarc=fail",
      returnPath: "<bounce@third.example>",
    },
    rawHeaders: null,
    lookups: { senderIp: "203.0.113.7", results: [] },
  } as Parameters<typeof analyzeMetadata>[0];
  const runs = 2000;
  const start = performance.now();
  for (let index = 0; index < runs; index++) analyzeMetadata(input);
  const engineMs = (performance.now() - start) / runs;
  // Gmail metadata read, then the lookups in parallel (IP, two domains,
  // SPF), then the engine and two database writes.
  const gmailMetadataMs = 300;
  const lookupsMs = Math.max(
    TOOL_LATENCY_MS.lookupIp,
    TOOL_LATENCY_MS.lookupDomain,
    TOOL_LATENCY_MS.verifyAuthentication,
  );
  const databaseMs = 60;
  return {
    engineMsMeasured: Number(engineMs.toFixed(3)),
    withLookupsMsEstimated: Math.round(
      gmailMetadataMs + lookupsMs + engineMs + databaseMs,
    ),
    withoutLookupsMsEstimated: Math.round(
      gmailMetadataMs + engineMs + databaseMs,
    ),
    assumptions:
      "Gmail metadata read 300 ms, lookups in parallel (slowest 700 ms), database 60 ms; engine time measured locally.",
  };
}

/* ---------- Report ---------- */

const sum = (values: number[]) => values.reduce((t, v) => t + v, 0);
const mean = (values: number[]) => sum(values) / Math.max(1, values.length);

async function main() {
  const rows: Awaited<ReturnType<typeof investigate>>[] = [];
  for (const scenario of SCENARIOS)
    for (const tuning of [BASELINE_TUNING, OPTIMIZED_TUNING])
      rows.push(await investigate(scenario, tuning));

  const summarize = (name: string) => {
    const set = rows.filter((row) => row.tuning === name);
    const stageIds = PHISHING_PLAYBOOK.stages.map((stage) => stage.id);
    return {
      scenarios: set.length,
      accuracy: `${set.filter((row) => row.correct).length}/${set.length}`,
      meanDurationMs: Math.round(mean(set.map((row) => row.durationMs))),
      meanTimeToVerdictMs: Math.round(
        mean(set.map((row) => row.timeToVerdictMs)),
      ),
      meanStageMs: Object.fromEntries(
        stageIds.map((id) => [
          id,
          Math.round(mean(set.map((row) => row.stageMs[id] ?? 0))),
        ]),
      ),
      meanModelCalls: mean(set.map((row) => row.modelCalls)),
      meanModelCallsByStage: Object.fromEntries(
        stageIds.map((id) => [
          id,
          mean(set.map((row) => row.modelCallsByStage[id] ?? 0)),
        ]),
      ),
      meanInputTokens: Math.round(mean(set.map((row) => row.inputTokens))),
      meanOutputTokens: Math.round(mean(set.map((row) => row.outputTokens))),
      meanCacheableInputShare: Number(
        mean(set.map((row) => row.cacheableInputShare)).toFixed(3),
      ),
      meanCostUsd: Number(mean(set.map((row) => row.costUsd)).toFixed(5)),
      meanExternalCalls: mean(set.map((row) => row.externalCalls)),
      meanLocalToolCalls: mean(set.map((row) => row.localToolCalls)),
      meanPrefetchedCalls: mean(set.map((row) => row.prefetchedCalls)),
      totalReusedCalls: sum(set.map((row) => row.reusedCalls)),
      totalRejectedCalls: sum(set.map((row) => row.rejectedCalls)),
      meanActionsRecorded: mean(set.map((row) => row.actionsRecorded)),
      meanEvidenceKeys: mean(set.map((row) => row.evidenceKeys.length)),
      totalMandatoryGaps: sum(set.map((row) => row.mandatoryGaps)),
    };
  };
  const baseline = summarize("baseline");
  const optimized = summarize("optimized");
  const consistency = SCENARIOS.map((scenario) => {
    const a = rows.find(
      (row) => row.scenario === scenario.id && row.tuning === "baseline",
    )!;
    const b = rows.find(
      (row) => row.scenario === scenario.id && row.tuning === "optimized",
    )!;
    return {
      scenario: scenario.id,
      baselineVerdict: a.verdict,
      optimizedVerdict: b.verdict,
      sameVerdict: a.verdict === b.verdict,
      sameEvidenceKeys:
        JSON.stringify(a.evidenceKeys) === JSON.stringify(b.evidenceKeys),
      // Order-independent: concurrent calls may finish in a different order.
      sameExternalCalls:
        JSON.stringify(Object.entries(a.externalCallsByService).sort()) ===
        JSON.stringify(Object.entries(b.externalCallsByService).sort()),
      sameGaps: a.mandatoryGaps === b.mandatoryGaps,
    };
  });

  // Estimated live performance: the recorded live baseline scaled by the
  // measured optimized/baseline ratios (same scenarios, same policy).
  const recorded = JSON.parse(
    readFileSync(
      "evaluation/results/2026-11-30-live-agent-deepseek/summary.json",
      "utf8",
    ),
  ) as {
    durationMs: number;
    modelCalls: number;
    inputTokens: number;
    outputTokens: number;
    costUsd: number;
  };
  const ratio = (key: keyof typeof baseline) =>
    (optimized[key] as number) / (baseline[key] as number);
  const callsRatio = ratio("meanModelCalls");
  const inputRatio = ratio("meanInputTokens");
  const durationRatio = ratio("meanDurationMs");
  const verdictRatio = optimized.meanTimeToVerdictMs / baseline.meanDurationMs;
  const estimatedLive = {
    method:
      "Recorded live run x (optimized / baseline) measured locally on the same scenarios. Output tokens scale with model calls only (no credit taken for the shorter-text rules).",
    durationMs: Math.round(recorded.durationMs * durationRatio),
    timeToVerdictMs: Math.round(recorded.durationMs * verdictRatio),
    modelCalls: Math.round(recorded.modelCalls * callsRatio),
    inputTokens: Math.round(recorded.inputTokens * inputRatio),
    outputTokens: Math.round(recorded.outputTokens * callsRatio),
  };
  const estimatedCost =
    (estimatedLive.inputTokens * RATES.input +
      estimatedLive.outputTokens * RATES.output) /
    1e6;

  const output = {
    generatedAt: new Date().toISOString(),
    labels: {
      measuredLocal:
        "Production agent code with the scripted reference policy and mock tools; tokens estimated from request size; latency simulated.",
      recordedLive:
        "evaluation/results/2026-11-30-live-agent-deepseek (unchanged).",
      estimatedLive: estimatedLive.method,
    },
    assumptions: {
      charsPerToken: CHARS_PER_TOKEN,
      ratesUsdPerMillion: RATES,
      modelLatency: MODEL_LATENCY,
      toolLatencyMs: TOOL_LATENCY_MS,
      timeScale: TIME_SCALE,
    },
    measuredLocal: { baseline, optimized },
    consistency,
    recordedLive: {
      durationMs: recorded.durationMs,
      modelCalls: recorded.modelCalls,
      inputTokens: recorded.inputTokens,
      outputTokens: recorded.outputTokens,
      costUsd: recorded.costUsd,
    },
    estimatedLive: {
      ...estimatedLive,
      costUsd: Number(estimatedCost.toFixed(4)),
    },
    cache: await cacheEffectiveness(),
    basicAnalysis: basicAnalysis(),
    rows,
  };
  mkdirSync("evaluation/benchmarks/phase6.4", { recursive: true });
  writeFileSync(
    "evaluation/benchmarks/phase6.4/results.json",
    `${JSON.stringify(output, null, 2)}\n`,
  );
  console.log(
    JSON.stringify(
      {
        measuredLocal: { baseline, optimized },
        consistency: consistency.every(
          (row) =>
            row.sameVerdict &&
            row.sameEvidenceKeys &&
            row.sameGaps &&
            row.sameExternalCalls,
        ),
        estimatedLive: output.estimatedLive,
        cache: output.cache,
        basicAnalysis: output.basicAnalysis,
      },
      null,
      2,
    ),
  );
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
