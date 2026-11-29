/*
 * Side-by-side evaluation of Playbook Agent providers on synthetic scenarios.
 *
 *   npx tsx scripts/playbook-eval.ts                          # scripted reference policy (free)
 *   npx tsx scripts/playbook-eval.ts --transcript phishing     # print one full investigation
 *   LIVE_PLAYBOOK_EVAL=true PLAYBOOK_AGENT_PROVIDER=deepseek npx tsx scripts/playbook-eval.ts --provider live
 *
 * Live runs call the configured model API and spend credits; they require
 * LIVE_PLAYBOOK_EVAL=true. External security tools are always the labelled
 * mock backend here, so results measure the agent, not the tools.
 */
import { writeFileSync } from "node:fs";
import { PHISHING_PLAYBOOK } from "../lib/playbook/definition";
import { createAgentExecutors } from "../lib/playbook/agent/executor";
import { runInvestigationInMemory } from "../lib/playbook/agent/in-memory";
import { ScriptedAnalystProvider } from "../lib/playbook/agent/providers/scripted";
import { createAgentProvider } from "../lib/playbook/agent/providers/config";
import { BudgetedProvider } from "../lib/playbook/agent/budget";
import {
  estimateCostMicros,
  type AgentModelProvider,
} from "../lib/playbook/agent/model";
import {
  SCENARIOS,
  scenarioBackend,
  scenarioContext,
} from "../evaluation/playbook-scenarios";

const args = process.argv.slice(2);
const flag = (name: string) => {
  const index = args.indexOf(`--${name}`);
  return index >= 0 ? args[index + 1] : undefined;
};

const HALLUCINATION_ERRORS = [
  "UNKNOWN_EVIDENCE_REFERENCE",
  "NO_SUPPORTING_TOOL_CALL",
  "NOT_APPLICABLE_UNPROVEN",
  "CLEAN_REQUIRES_CLEAN_EVIDENCE",
  "BENIGN_NOT_ALLOWED_WITH_GAPS",
  "MALICIOUS_NEEDS_SUSPICIOUS_EVIDENCE",
  "VERDICT_NEEDS_EVIDENCE",
];

function provider(): AgentModelProvider {
  if ((flag("provider") ?? "scripted") === "scripted")
    return new ScriptedAnalystProvider();
  if (process.env.LIVE_PLAYBOOK_EVAL !== "true") {
    console.error(
      "Live evaluation spends API credits. Set LIVE_PLAYBOOK_EVAL=true to confirm.",
    );
    process.exit(1);
  }
  const budget = Number(flag("budget-usd") ?? "");
  if (!Number.isFinite(budget) || budget <= 0) {
    console.error("Live evaluation requires --budget-usd <maximum dollars>.");
    process.exit(1);
  }
  // Hard cap: every model call is refused once the budget would be exceeded.
  return new BudgetedProvider(
    createAgentProvider(),
    Math.round(budget * 1_000_000),
  );
}

type Call = {
  tool: string;
  status: string;
  note?: string;
  args: unknown;
  evidenceKeys: string[];
  simulated?: boolean;
};

async function transcript(id: string) {
  const scenario = SCENARIOS.find((item) => item.id === id);
  if (!scenario) throw new Error(`Unknown scenario ${id}`);
  const model = provider();
  const result = await runInvestigationInMemory(
    scenarioContext(scenario),
    createAgentExecutors(
      PHISHING_PLAYBOOK.stages,
      model,
      scenarioBackend(scenario),
    ),
  );
  return renderTranscript(scenario, model, result);
}

function renderTranscript(
  scenario: (typeof SCENARIOS)[number],
  model: AgentModelProvider,
  result: Awaited<ReturnType<typeof runInvestigationInMemory>>,
) {
  const lines = [
    `# Investigation: ${scenario.id}`,
    "",
    `Agent: ${model.provider}/${model.model}. External tools: mock (simulated data).`,
    `Scenario: ${scenario.description}`,
    "",
  ];
  for (const stage of result.stages) {
    const output = stage.output as {
      toolCalls: Call[];
      actionAssessments: Record<
        string,
        { assessment: string; evidenceRefs: string[] }
      >;
      stageSummary: string | null;
      decision: string;
      nextStepRationale: string | null;
      trace: { text: string }[];
    };
    lines.push(`## ${stage.stageId} - ${stage.status}`, "");
    for (const turn of output.trace)
      if (turn.text) lines.push(`> ${turn.text}`);
    lines.push("", "Tool calls:");
    for (const call of output.toolCalls)
      lines.push(
        `- \`${call.tool}(${JSON.stringify(call.args)})\` -> ${call.status}${call.note ? ` (${call.note})` : ""}${call.evidenceKeys.length ? ` evidence: ${call.evidenceKeys.join(", ")}` : ""}${call.simulated ? " [simulated]" : ""}`,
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
  const verdict = result.stages.find((stage) => stage.stageId === "verdict")!
    .output as {
    classification: string;
    confidence: string;
    rationale: string;
    evidenceRefs: string[];
    recommendedActions?: { type: string; requiresApproval: boolean }[];
  };
  lines.push(
    "## Final verdict",
    "",
    `- Proposed by agent: ${result.proposedVerdict} (${verdict.confidence}), citing ${verdict.evidenceRefs?.join(", ")}`,
    `- After backend guard: **${result.verdict}**`,
    `- Mandatory coverage gaps: ${result.mandatoryGaps.map((gap) => `${gap.stageId}.${gap.actionId}:${gap.reason}`).join(", ") || "none"}`,
    `- Proposed actions (awaiting approval): ${(verdict.recommendedActions ?? []).map((item) => item.type).join(", ") || "none"}`,
  );
  return lines.join("\n");
}

async function evaluate() {
  const model = provider();
  const only = flag("scenarios")?.split(",");
  const rows = [];
  const budget = model instanceof BudgetedProvider ? model : null;
  let largestScenarioMicros = 0;
  for (const scenario of SCENARIOS.filter(
    (item) => !only || only.includes(item.id),
  )) {
    // Do not start a scenario that could not finish within the remaining budget.
    if (
      budget &&
      budget.remainingMicros() < Math.max(50_000, largestScenarioMicros * 1.5)
    ) {
      const row = {
        scenario: scenario.id,
        expected: scenario.expected.join("|"),
        verdict: "SKIPPED_BUDGET",
        correct: false,
        latencyMs: 0,
        error: "BUDGET_RESERVE",
      };
      rows.push(row);
      console.log(JSON.stringify(row));
      continue;
    }
    const spentBefore = budget?.spentMicros ?? 0;
    const started = Date.now();
    let row;
    try {
      const result = await runInvestigationInMemory(
        scenarioContext(scenario),
        createAgentExecutors(
          PHISHING_PLAYBOOK.stages,
          model,
          scenarioBackend(scenario),
        ),
      );
      const transcripts = flag("transcripts-dir");
      if (transcripts)
        writeFileSync(
          `${transcripts}/${scenario.id}.md`,
          renderTranscript(scenario, model, result),
        );
      const outputs = result.stages.map(
        (stage) =>
          stage.output as {
            toolCalls: Call[];
            usage: { inputTokens: number; outputTokens: number };
            endReason: string;
          },
      );
      const calls = outputs.flatMap((output) => output.toolCalls);
      const actions = result.stages.flatMap((stage) => stage.actions ?? []);
      const usage = outputs.reduce(
        (sum, output) => ({
          inputTokens: sum.inputTokens + output.usage.inputTokens,
          outputTokens: sum.outputTokens + output.usage.outputTokens,
        }),
        { inputTokens: 0, outputTokens: 0 },
      );
      row = {
        scenario: scenario.id,
        expected: scenario.expected.join("|"),
        verdict: result.verdict,
        correct: scenario.expected.includes(result.verdict),
        actionsRecorded: `${actions.filter((action) => action.reason !== "ACTION_NOT_REPORTED").length}/${actions.length}`,
        stagesCompleted: outputs.filter(
          (output) => output.endReason === "COMPLETED",
        ).length,
        toolCalls: calls.length,
        rejectedCalls: calls.filter((call) => call.status === "REJECTED")
          .length,
        hallucinationFlags: calls.filter((call) =>
          HALLUCINATION_ERRORS.includes(call.note ?? ""),
        ).length,
        latencyMs: Date.now() - started,
        inputTokens: usage.inputTokens,
        outputTokens: usage.outputTokens,
        costUsd: (estimateCostMicros(usage, model.rates) ?? 0) / 1_000_000,
        error: null,
      };
    } catch (error) {
      row = {
        scenario: scenario.id,
        expected: scenario.expected.join("|"),
        verdict: "ERROR",
        correct: false,
        error: error instanceof Error ? error.message : "ERROR",
        latencyMs: Date.now() - started,
      };
    }
    if (budget)
      largestScenarioMicros = Math.max(
        largestScenarioMicros,
        budget.spentMicros - spentBefore,
      );
    rows.push(row);
    console.log(JSON.stringify(row));
  }
  const ok = rows.filter((row) => row.correct).length;
  const summary = {
    provider: `${model.provider}/${model.model}`,
    scenarios: rows.length,
    accuracy: `${ok}/${rows.length}`,
    totalRejectedCalls: rows.reduce(
      (sum, row) =>
        sum + ("rejectedCalls" in row ? (row.rejectedCalls as number) : 0),
      0,
    ),
    totalHallucinationFlags: rows.reduce(
      (sum, row) =>
        sum +
        ("hallucinationFlags" in row ? (row.hallucinationFlags as number) : 0),
      0,
    ),
    totalCostUsd: rows.reduce(
      (sum, row) => sum + ("costUsd" in row ? (row.costUsd as number) : 0),
      0,
    ),
    meanLatencyMs: Math.round(
      rows.reduce((sum, row) => sum + row.latencyMs, 0) /
        Math.max(1, rows.length),
    ),
  };
  if (budget)
    Object.assign(summary, {
      budgetUsd: budget.limitMicros / 1_000_000,
      spentUsd: budget.spentMicros / 1_000_000,
      modelCalls: budget.calls,
      inputTokens: budget.inputTokens,
      outputTokens: budget.outputTokens,
    });
  console.log(JSON.stringify({ summary }));
  const out = flag("out");
  if (out) writeFileSync(out, JSON.stringify({ summary, rows }, null, 2));
}

const id = flag("transcript");
if (id) console.log(await transcript(id));
else await evaluate();
