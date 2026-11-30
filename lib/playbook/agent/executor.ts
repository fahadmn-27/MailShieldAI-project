import { addressDomain } from "../header-core";
import { parseReceivedChain } from "../header-core";
import {
  verdictRelevantStageIds,
  type PlaybookStageDefinition,
} from "../definition";
import { securityCoverage } from "../state";
import type {
  ActionResult,
  EvidenceItem,
  EvidenceObservation,
  GapReason,
  StageExecutionResult,
  StageFacts,
} from "../state";
import type { InvestigationContext, StageExecutor } from "../stages";
import type { ExternalToolBackend } from "../tools/external";
import {
  CONTROL_TOOLS,
  buildIndicators,
  permittedControlTools,
  permittedDataTools,
  type ToolExecution,
  type ToolRuntime,
} from "./toolbox";
import {
  estimateCostMicros,
  type AgentModelProvider,
  type AgentToolCall,
  type AgentToolResult,
  type AgentToolSpec,
} from "./model";
import {
  AGENT_PROMPT_VERSION,
  AGENT_PROMPT_VERSION_OPTIMIZED,
  AGENT_SYSTEM_PROMPT,
  AGENT_SYSTEM_PROMPT_OPTIMIZED,
  compactStageBrief,
  stageBrief,
} from "./prompt";
import {
  OPTIMIZED_TUNING,
  compactForModel,
  prefetchPlan,
  withAdvertisedLimits,
  type AgentTuning,
} from "./tuning";

/*
 * The AI Playbook Agent loop for one stage. The model decides which
 * permitted tool to call next and interprets the results; the backend:
 * - exposes only the tools the playbook allows in this stage,
 * - validates every argument against a strict schema,
 * - runs tools and creates evidence (the model only cites evidence keys),
 * - accepts PERFORMED only after a successful call of a matching tool,
 * - accepts NOT_APPLICABLE only when a tool proved the fact,
 * - rejects CLEAN without clean reputation evidence and BENIGN with gaps,
 * - turns anything unrecorded into a coverage gap.
 */

export const AGENT_LIMITS = {
  maxTurns: 14,
  maxToolCalls: 40,
  maxCallsPerTurn: 8,
};

type CallRecord = {
  turn: number;
  /** SYSTEM for calls the backend made before the agent's first turn. */
  by?: "SYSTEM";
  tool: string;
  args: unknown;
  status: string;
  reason?: string;
  evidenceKeys: string[];
  simulated?: boolean;
  note?: string;
};

type RecordedAction = ActionResult & {
  data: {
    assessment: string;
    evidenceRefs: string[];
    supportingCalls: string[];
  };
};

function json(value: unknown) {
  return JSON.stringify(value);
}

const REASON_FROM_STATUS: Record<string, GapReason> = {
  UNAVAILABLE: "SERVICE_UNAVAILABLE",
  RATE_LIMITED: "RATE_LIMITED",
  ERROR: "TOOL_ERROR",
};

/** Per-run consent for actions that send more than an indicator to a third party. */
export type RunConsent = { urlSubmission: boolean; fileUpload: boolean };
export const NO_SUBMISSION_CONSENT: RunConsent = {
  urlSubmission: false,
  fileUpload: false,
};

/** Execution order within a turn; unknown names run first and are rejected. */
export function executionRank(name: string) {
  if (name === "complete_stage") return 3;
  if (name === "record_action") return 2;
  if (
    name === "submit_verdict" ||
    name === "propose_actions" ||
    name === "write_report"
  )
    return 1;
  return 0;
}

/** Runs `work` over `items` with at most `limit` in flight; results keep input order. */
export async function mapLimit<T, R>(
  items: T[],
  limit: number,
  work: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let next = 0;
  const lanes = Array.from(
    { length: Math.max(1, Math.min(limit, items.length)) },
    async () => {
      while (next < items.length) {
        const index = next++;
        results[index] = await work(items[index], index);
      }
    },
  );
  await Promise.all(lanes);
  return results;
}

export function createAgentStageExecutor(
  stage: PlaybookStageDefinition,
  provider: AgentModelProvider,
  backend: ExternalToolBackend,
  limits = AGENT_LIMITS,
  consent: RunConsent = NO_SUBMISSION_CONSENT,
  tuning: AgentTuning = OPTIMIZED_TUNING,
): StageExecutor {
  return async (
    context: InvestigationContext,
  ): Promise<StageExecutionResult> => {
    const dataTools = permittedDataTools(stage);
    const controlNames = permittedControlTools(stage);
    const specs: AgentToolSpec[] = [
      ...dataTools.map((item) => ({
        name: item.name,
        description: item.description,
        inputSchema: item.jsonSchema,
      })),
      ...controlNames.map((name) => ({
        name,
        description: CONTROL_TOOLS[name].description,
        inputSchema: tuning.compactContext
          ? withAdvertisedLimits(name, CONTROL_TOOLS[name].jsonSchema)
          : CONTROL_TOOLS[name].jsonSchema,
      })),
    ];
    const headers =
      context.email.rawHeaders ??
      (await context
        .loadRaw()
        .then((raw) => (raw.available ? raw.headers : null)));
    const publicIps = [
      ...new Set(parseReceivedChain(headers).flatMap((hop) => hop.publicIps)),
    ];
    const runtime: ToolRuntime = {
      context,
      compact: tuning.compactContext,
      backend,
      indicators: buildIndicators(context, publicIps),
      knownEvidence: new Map(),
      consent,
    };
    for (const prior of context.priorStages)
      for (const item of prior.evidence)
        runtime.knownEvidence.set(item.dedupKey, {
          observation: item.observation as EvidenceObservation,
          source: item.source ?? "unknown",
          simulated: Boolean(item.simulated),
          kind: item.kind,
          value: item.value,
        });

    const evidence = new Map<string, EvidenceItem>();
    const facts: StageFacts = {};
    const calls: CallRecord[] = [];
    const recorded = new Map<string, RecordedAction>();
    const trace: { turn: number; text: string; calls: string[] }[] = [];
    const output: Record<string, unknown> = {};
    const violations: string[] = [];
    let completion: {
      summary: string;
      decision: string;
      nextStepRationale: string;
    } | null = null;
    let completeAttempts = 0;
    let decisionAsProposed: string | null = null;
    const usage = { inputTokens: 0, outputTokens: 0, cachedInputTokens: 0 };
    const event = (type: string, detail: Record<string, unknown>) =>
      context.recordEvent?.(type, type.startsWith("TOOL") ? "TOOL" : "AGENT", {
        stageId: stage.id,
        ...detail,
      });

    const actionFor = (playbookTools: string[]) =>
      stage.requiredActions.find((action) =>
        action.tools.some((id) => playbookTools.includes(id)),
      )?.id ?? stage.requiredActions[0].id;

    // Results the backend pre-collected this stage, by tool and arguments:
    // an identical call by the agent reuses them instead of running again.
    const collected = new Map<string, { evidenceKeys: string[] }>();
    const callKey = (name: string, args: unknown) =>
      `${name}:${JSON.stringify(args ?? {})}`;
    const modelJson = (value: Record<string, unknown>) =>
      json(tuning.compactContext ? compactForModel(value) : value);

    /**
     * Executes one data tool call. Executions may run concurrently; their
     * effects (evidence, facts, audit records, events) are applied by
     * `commit`, which the caller invokes in the agent's original order.
     */
    const prepareDataTool = async (
      call: AgentToolCall,
      turn: number,
      by?: "SYSTEM",
    ): Promise<{ result: AgentToolResult; commit: () => void }> => {
      const definition = dataTools.find((item) => item.name === call.name);
      if (!definition)
        return {
          result: {
            callId: call.id,
            isError: true,
            content: json({
              status: "REJECTED",
              error: "TOOL_NOT_PERMITTED",
              permitted: specs.map((item) => item.name),
            }),
          },
          commit: () => {
            violations.push(
              `Tool ${call.name} is not permitted in ${stage.id}.`,
            );
            calls.push({
              turn,
              tool: call.name,
              args: call.args,
              status: "REJECTED",
              evidenceKeys: [],
              note: "TOOL_NOT_PERMITTED",
            });
          },
        };
      const parsed = definition.schema.safeParse(call.args ?? undefined);
      if (!parsed.success)
        return {
          result: {
            callId: call.id,
            isError: true,
            content: json({
              status: "REJECTED",
              error: "ARGUMENT_REJECTED",
              issues: parsed.error.issues
                .slice(0, 5)
                .map((issue) => issue.message),
            }),
          },
          commit: () => {
            violations.push(`Invalid arguments for ${call.name}.`);
            calls.push({
              turn,
              tool: call.name,
              args: call.args,
              status: "REJECTED",
              evidenceKeys: [],
              note: "ARGUMENT_REJECTED",
            });
          },
        };
      const reused = by ? null : collected.get(callKey(call.name, parsed.data));
      if (reused)
        return {
          result: {
            callId: call.id,
            isError: false,
            content: json({
              status: "OK",
              evidenceKeys: reused.evidenceKeys,
              note: "Already collected by the backend for this stage: the result is in preCollected.",
            }),
          },
          commit: () => {
            calls.push({
              turn,
              tool: call.name,
              args: parsed.data,
              status: "OK",
              evidenceKeys: reused.evidenceKeys,
              note: "REUSED_PRECOLLECTED",
            });
          },
        };
      let execution: ToolExecution;
      try {
        execution = await definition.run(runtime, parsed.data as never);
      } catch {
        execution = {
          status: "ERROR",
          reason: "TOOL_ERROR",
          data: {
            error: "TOOL_ERROR",
            meaning:
              "No result. This is a coverage gap, not evidence of safety.",
          },
          evidence: [],
        };
      }
      const actionId = actionFor(definition.playbookTools);
      const record: CallRecord = {
        turn,
        ...(by ? { by } : {}),
        tool: call.name,
        args: parsed.data,
        status: execution.status,
        reason: execution.reason,
        evidenceKeys: execution.evidence.map((item) => item.dedupKey),
        simulated: execution.simulated,
      };
      const commit = () => {
        if (execution.status === "REJECTED")
          violations.push(`${call.name} rejected its arguments.`);
        for (const item of execution.evidence) {
          const full: EvidenceItem = { ...item, actionId };
          evidence.set(item.dedupKey, full);
          runtime.knownEvidence.set(item.dedupKey, {
            observation: item.observation,
            source: item.source,
            simulated: Boolean(execution.simulated),
            kind: item.kind,
            value: item.value,
          });
        }
        Object.assign(facts, execution.facts ?? {});
        if (execution.status === "OK" && execution.output)
          Object.assign(output, execution.output);
        calls.push(record);
        if (by && execution.status === "OK")
          collected.set(callKey(call.name, parsed.data), {
            evidenceKeys: record.evidenceKeys,
          });
        event("TOOL_CALLED", {
          tool: call.name,
          args: parsed.data,
          status: execution.status,
          reason: execution.reason ?? null,
          evidenceKeys: record.evidenceKeys,
          simulated: Boolean(execution.simulated),
          ...(by ? { prefetchedBy: by } : {}),
        });
      };
      return {
        commit,
        result: {
          callId: call.id,
          isError: execution.status !== "OK",
          content: modelJson({
            status: execution.status,
            ...(execution.status === "REJECTED"
              ? { error: "ARGUMENT_REJECTED" }
              : {}),
            reason: execution.reason ?? null,
            evidenceKeys: record.evidenceKeys,
            // The backend's factual label for each new evidence item.
            evidence: execution.evidence.map((item) => ({
              key: item.dedupKey,
              observation: item.observation,
              source: item.source,
            })),
            result: execution.data,
          }),
        },
      };
    };

    const reject = (
      call: AgentToolCall,
      turn: number,
      error: string,
      detail: unknown = {},
    ): AgentToolResult => {
      violations.push(`${call.name}: ${error}`);
      calls.push({
        turn,
        tool: call.name,
        args: call.args,
        status: "REJECTED",
        evidenceKeys: [],
        note: error,
      });
      event("AGENT_CALL_REJECTED", { tool: call.name, error });
      return {
        callId: call.id,
        isError: true,
        content: json({ status: "REJECTED", error, ...(detail as object) }),
      };
    };

    const playbookToolsOf = (toolName: string): string[] => {
      const data = dataTools.find((item) => item.name === toolName);
      if (data) return data.playbookTools;
      const control = CONTROL_TOOLS[toolName as keyof typeof CONTROL_TOOLS] as
        { playbookTool?: string } | undefined;
      return control?.playbookTool ? [control.playbookTool] : [];
    };

    const unknownRefs = (refs: string[]) =>
      refs.filter((key) => !runtime.knownEvidence.has(key));

    const runControlTool = (
      call: AgentToolCall,
      turn: number,
    ): AgentToolResult => {
      const name = call.name as keyof typeof CONTROL_TOOLS;
      if (!controlNames.includes(name))
        return reject(call, turn, "TOOL_NOT_PERMITTED");
      const parsed = CONTROL_TOOLS[name].schema.safeParse(
        call.args ?? undefined,
      );
      if (!parsed.success)
        return reject(call, turn, "ARGUMENT_REJECTED", {
          issues: parsed.error.issues
            .slice(0, 5)
            .map((issue) => `${issue.path.join(".")}: ${issue.message}`),
        });
      // A control call counts as a successful tool call only once accepted.
      const accept = () =>
        calls.push({
          turn,
          tool: call.name,
          args: parsed.data,
          status: "OK",
          evidenceKeys: [],
        });

      if (name === "record_action") {
        const args = parsed.data as import("zod").infer<
          typeof CONTROL_TOOLS.record_action.schema
        >;
        const definition = stage.requiredActions.find(
          (action) => action.id === args.actionId,
        );
        if (!definition)
          return reject(call, turn, "UNKNOWN_ACTION", {
            actions: stage.requiredActions.map((action) => action.id),
          });
        const missing = unknownRefs(args.evidenceRefs);
        if (missing.length)
          return reject(call, turn, "UNKNOWN_EVIDENCE_REFERENCE", {
            unknown: missing,
            note: "Cite only evidence keys returned by tools.",
          });
        const matching = calls.filter((entry) =>
          playbookToolsOf(entry.tool).some((id) =>
            definition.tools.includes(id),
          ),
        );
        const succeeded = matching.filter((entry) => entry.status === "OK");
        let outcome = args.outcome;
        let reason: GapReason | undefined =
          args.reason === "NONE" ? undefined : args.reason;
        if (outcome === "PERFORMED" && !succeeded.length) {
          const failed = matching.find(
            (entry) =>
              entry.status in REASON_FROM_STATUS ||
              entry.status === "UNAVAILABLE",
          );
          if (!failed)
            return reject(call, turn, "NO_SUPPORTING_TOOL_CALL", {
              note: `Call a tool for ${definition.id} before recording it as PERFORMED.`,
              tools: definition.tools,
            });
          // The tool did not produce a result: the action cannot be PERFORMED.
          outcome = "NOT_PERFORMED";
          reason =
            (failed.reason as GapReason) ??
            REASON_FROM_STATUS[failed.status] ??
            "TOOL_ERROR";
          violations.push(
            `${definition.id} claimed PERFORMED after a failed tool; recorded as NOT_PERFORMED.`,
          );
        }
        if (
          outcome === "NOT_APPLICABLE" &&
          (!definition.notApplicableWhen ||
            facts[definition.notApplicableWhen] !== true)
        )
          return reject(call, turn, "NOT_APPLICABLE_UNPROVEN", {
            note: "Not applicable requires a tool result proving it (e.g. list_urls returned none).",
          });
        if (outcome === "NOT_PERFORMED" && !reason) reason = "TOOL_ERROR";
        if (args.assessment === "CLEAN") {
          const cited = args.evidenceRefs.map((key) =>
            runtime.knownEvidence.get(key)!,
          );
          const cleanExternal = cited.some(
            (item) =>
              item.observation === "CLEAN" && !item.source.startsWith("local."),
          );
          if (
            !cleanExternal ||
            cited.some((item) => item.observation === "UNKNOWN")
          )
            return reject(call, turn, "CLEAN_REQUIRES_CLEAN_EVIDENCE", {
              note: "CLEAN needs cited clean reputation or verification evidence and no UNKNOWN results. Use NO_FINDING or INCONCLUSIVE.",
            });
        }
        const entry: RecordedAction = {
          actionId: definition.id,
          outcome,
          reason,
          summary: args.summary,
          tools: [...new Set(matching.map((item) => item.tool))],
          data: {
            assessment: args.assessment,
            evidenceRefs: args.evidenceRefs,
            supportingCalls: succeeded.map((item) => item.tool),
          },
        };
        recorded.set(definition.id, entry);
        accept();
        event("AGENT_ACTION_RECORDED", {
          actionId: definition.id,
          outcome,
          reason: reason ?? null,
          assessment: args.assessment,
          evidenceRefs: args.evidenceRefs,
        });
        return {
          callId: call.id,
          isError: false,
          content: json({
            status: "OK",
            recorded: definition.id,
            outcome,
            reason: reason ?? null,
            evidenceKeys: [],
          }),
        };
      }

      if (name === "submit_verdict") {
        const args = parsed.data as import("zod").infer<
          typeof CONTROL_TOOLS.submit_verdict.schema
        >;
        const missing = unknownRefs(args.evidenceRefs);
        if (missing.length)
          return reject(call, turn, "UNKNOWN_EVIDENCE_REFERENCE", {
            unknown: missing,
          });
        if (args.classification !== "INCONCLUSIVE" && !args.evidenceRefs.length)
          return reject(call, turn, "VERDICT_NEEDS_EVIDENCE");
        // Security coverage of the evidence stages so far (all precede the verdict).
        const coverage = securityCoverage(
          context.priorStages,
          verdictRelevantStageIds(context.playbook),
        );
        if (args.classification === "BENIGN" && coverage.securityGaps.length)
          return reject(call, turn, "BENIGN_NOT_ALLOWED_WITH_GAPS", {
            mandatoryGaps: coverage.securityGaps.map(
              (gap) => `${gap.stageId}.${gap.actionId}:${gap.reason}`,
            ),
            note: "Missing evidence is never safe. Use INCONCLUSIVE.",
          });
        if (args.classification === "BENIGN" && coverage.unknownEvidence.length)
          return reject(
            call,
            turn,
            "BENIGN_NOT_ALLOWED_WITH_UNKNOWN_EVIDENCE",
            {
              unknownEvidence: coverage.unknownEvidence,
              note: "Some security checks returned UNKNOWN. Unverified evidence is never safe. Use INCONCLUSIVE.",
            },
          );
        if (
          args.classification === "MALICIOUS_PHISHING" &&
          !args.evidenceRefs.some((key) =>
            ["SUSPICIOUS", "MALICIOUS"].includes(
              runtime.knownEvidence.get(key)!.observation,
            ),
          )
        )
          return reject(call, turn, "MALICIOUS_NEEDS_SUSPICIOUS_EVIDENCE");
        output.classification = args.classification;
        output.confidence = args.confidence;
        output.rationale = args.rationale;
        output.evidenceRefs = args.evidenceRefs;
        output.simulatedEvidenceCited = args.evidenceRefs.some(
          (key) => runtime.knownEvidence.get(key)!.simulated,
        );
        accept();
        event("AGENT_VERDICT_SUBMITTED", {
          classification: args.classification,
          confidence: args.confidence,
          evidenceRefs: args.evidenceRefs,
        });
        return {
          callId: call.id,
          isError: false,
          content: json({ status: "OK", accepted: true, evidenceKeys: [] }),
        };
      }

      if (name === "propose_actions") {
        const args = parsed.data as import("zod").infer<
          typeof CONTROL_TOOLS.propose_actions.schema
        >;
        const missing = unknownRefs(
          args.actions.flatMap((item) => item.evidenceRefs),
        );
        if (missing.length)
          return reject(call, turn, "UNKNOWN_EVIDENCE_REFERENCE", {
            unknown: missing,
          });
        const proposals = args.actions.map((item) => ({
          ...item,
          requiresApproval: true,
          status: "PROPOSED",
        }));
        output.recommendedActions = [
          ...((output.recommendedActions as unknown[]) ?? []),
          ...proposals,
        ];
        accept();
        event("AGENT_ACTIONS_PROPOSED", {
          actions: proposals.map((item) => item.type),
        });
        return {
          callId: call.id,
          isError: false,
          content: json({
            status: "OK",
            accepted: proposals.length,
            evidenceKeys: [],
            note: "Proposals are stored for user approval; nothing was executed.",
          }),
        };
      }

      if (name === "write_report") {
        const args = parsed.data as import("zod").infer<
          typeof CONTROL_TOOLS.write_report.schema
        >;
        // The factual part of the report is assembled by the backend from
        // recorded evidence, so the model writes only a short narrative.
        const verdictOutput = (context.priorStages.find(
          (item) => item.stageId === "verdict",
        )?.output ?? {}) as {
          classification?: string;
          confidence?: string;
          recommendedActions?: { type: string; target: string }[];
        };
        output.report = {
          summary: args.summary,
          lessonsLearned: args.lessonsLearned,
          generated: {
            verdict: verdictOutput.classification ?? null,
            confidence: verdictOutput.confidence ?? null,
            flaggedEvidence: [...runtime.knownEvidence.entries()]
              .filter(([, item]) =>
                ["SUSPICIOUS", "MALICIOUS"].includes(item.observation),
              )
              .slice(0, 40)
              .map(([key, item]) => ({
                key,
                observation: item.observation,
                source: item.source,
                simulated: item.simulated,
              })),
            coverageGaps: context.priorStages.flatMap((item) =>
              item.gaps
                .filter((gap) => gap.mandatory)
                .map((gap) => `${item.stageId}.${gap.actionId}:${gap.reason}`),
            ),
            proposedActions: (verdictOutput.recommendedActions ?? [])
              .slice(0, 20)
              .map((item) => ({ type: item.type, target: item.target })),
          },
        };
        accept();
        return {
          callId: call.id,
          isError: false,
          content: json({ status: "OK", saved: true, evidenceKeys: [] }),
        };
      }

      // complete_stage
      const args = parsed.data as import("zod").infer<
        typeof CONTROL_TOOLS.complete_stage.schema
      >;
      const unrecorded = stage.requiredActions
        .filter((action) => action.mandatory && !recorded.has(action.id))
        .map((action) => action.id);
      completeAttempts++;
      if (unrecorded.length && completeAttempts === 1)
        return reject(call, turn, "MANDATORY_ACTIONS_UNRECORDED", {
          unrecorded,
          note: "Record them (NOT_PERFORMED with a reason if a tool could not run). Calling complete_stage again records them as gaps.",
        });
      if (
        stage.id === "verdict" &&
        !output.classification &&
        completeAttempts === 1
      )
        return reject(call, turn, "VERDICT_NOT_SUBMITTED", {
          note: "Call submit_verdict first.",
        });
      // A stage without a decision question has no decision to make: the
      // backend records NOT_APPLICABLE deterministically, whatever the model
      // sent, and keeps the model's answer for the audit trail.
      const decision = stage.decision ? args.decision : "NOT_APPLICABLE";
      if (decision !== args.decision) decisionAsProposed = args.decision;
      completion = { ...args, decision };
      accept();
      event("AGENT_STAGE_COMPLETED", {
        decision,
        ...(decision !== args.decision
          ? { decisionAsProposed: args.decision }
          : {}),
        unrecorded,
      });
      return {
        callId: call.id,
        isError: false,
        content: json({ status: "OK", completed: true, evidenceKeys: [] }),
      };
    };

    // Phase 6.4: the stage's local inventory tools run before the first
    // model call (in parallel), under the same Deep Check checks.
    const preCollected: {
      tool: string;
      args: Record<string, unknown>;
      [key: string]: unknown;
    }[] = [];
    if (tuning.prefetch) {
      if (context.assertActive) await context.assertActive();
      const plan = prefetchPlan(
        stage,
        new Set(dataTools.map((item) => item.name)),
        runtime.indicators,
      );
      const outcomes = await mapLimit(
        plan,
        tuning.parallelTools,
        (item, index) =>
          prepareDataTool(
            { id: `prefetch_${index + 1}`, name: item.name, args: item.args },
            0,
            "SYSTEM",
          ),
      );
      outcomes.forEach((outcome, index) => {
        outcome.commit();
        preCollected.push({
          tool: plan[index].name,
          args: plan[index].args,
          ...(JSON.parse(outcome.result.content) as Record<string, unknown>),
        });
      });
    }
    const toolNames = specs.map((item) => item.name);
    const session = provider.startSession(
      tuning.compactContext
        ? AGENT_SYSTEM_PROMPT_OPTIMIZED
        : AGENT_SYSTEM_PROMPT,
      specs,
    );
    let pending: { userText?: string; toolResults?: AgentToolResult[] } = {
      userText: tuning.compactContext
        ? compactStageBrief(
            stage,
            context,
            runtime.indicators,
            toolNames,
            preCollected,
            {
              // get_investigation_findings already returns all earlier evidence.
              evidenceLedger: !preCollected.some(
                (item) => item.tool === "get_investigation_findings",
              ),
            },
          )
        : stageBrief(
            stage,
            context,
            runtime.indicators,
            toolNames,
            preCollected,
          ),
    };
    let toolCallCount = 0;
    let endReason = "COMPLETED";
    for (let turn = 1; ; turn++) {
      if (turn > limits.maxTurns) {
        endReason = "TURN_LIMIT";
        break;
      }
      // Expiry or revocation of the Deep Check stops further AI calls.
      if (context.assertActive) await context.assertActive();
      let step;
      try {
        step = await session.next(pending);
      } catch (error) {
        // Provider failures retry the stage later; they never produce a result.
        // A refusal by a spending cap is reported as such, not as a provider error.
        if (error instanceof Error && error.message === "BUDGET_EXCEEDED")
          throw new Error("BUDGET_EXCEEDED");
        const status = (error as { status?: number }).status;
        throw new Error(
          status === 429
            ? "AGENT_RATE_LIMITED"
            : status === 401 || status === 403
              ? "AGENT_AUTH_FAILED"
              : "AGENT_PROVIDER_ERROR",
        );
      }
      usage.inputTokens += step.usage.inputTokens;
      usage.outputTokens += step.usage.outputTokens;
      usage.cachedInputTokens += step.usage.cachedInputTokens ?? 0;
      if (step.stop === "refusal") throw new Error("AGENT_REFUSED");
      trace.push({
        turn,
        text: step.text.slice(0, 1500),
        calls: step.toolCalls.map((item) => item.name),
      });
      if (step.text.trim())
        event("AGENT_REASONING", { turn, text: step.text.slice(0, 1500) });
      if (!step.toolCalls.length) {
        endReason =
          step.stop === "max_tokens"
            ? "OUTPUT_LIMIT"
            : "MODEL_ENDED_WITHOUT_COMPLETE";
        break;
      }
      // Within one turn, run evidence-producing tools first, then verdict,
      // proposal and report tools, then record_action, then complete_stage.
      // Each record is still validated against the calls that actually
      // succeeded and the evidence they produced; results go back to the
      // model in its original order.
      const results: AgentToolResult[] = new Array(step.toolCalls.length);
      const order = step.toolCalls
        .map((call, index) => ({ call, index, rank: executionRank(call.name) }))
        .sort((a, b) => a.rank - b.rank || a.index - b.index);
      const admitted: { call: AgentToolCall; index: number }[] = [];
      for (const { call, index } of order) {
        if (
          index >= limits.maxCallsPerTurn ||
          toolCallCount >= limits.maxToolCalls
        ) {
          results[index] = reject(call, turn, "TOOL_CALL_LIMIT");
          continue;
        }
        toolCallCount++;
        admitted.push({ call, index });
      }
      // Data tools run concurrently (bounded by the tuning; 1 = one at a
      // time) and are applied in order; control tools run afterwards, in
      // order, so every record is validated against completed results.
      const dataCalls = admitted.filter(
        ({ call }) => !(call.name in CONTROL_TOOLS),
      );
      // The Deep Check must still be valid when the agent's tools run, not
      // only when the model was called (expiry or revocation mid-turn).
      if (dataCalls.length && context.assertActive)
        await context.assertActive();
      const outcomes = await mapLimit(
        dataCalls,
        tuning.parallelTools,
        ({ call }) => prepareDataTool(call, turn),
      );
      dataCalls.forEach(({ index }, position) => {
        outcomes[position].commit();
        results[index] = outcomes[position].result;
      });
      for (const { call, index } of admitted)
        if (call.name in CONTROL_TOOLS)
          results[index] = runControlTool(call, turn);
      if (completion) break;
      if (toolCallCount >= limits.maxToolCalls) {
        endReason = "TOOL_CALL_LIMIT";
        break;
      }
      pending = { toolResults: results };
    }

    const finalCompletion = completion as {
      summary: string;
      decision: string;
      nextStepRationale: string;
    } | null;
    const simulated = calls.some((item) => item.simulated);
    return {
      actions: [...recorded.values()],
      evidence: [...evidence.values()],
      facts,
      output: {
        ...output,
        ...(stage.id === "verdict" && !output.classification
          ? {
              classification: "INCONCLUSIVE",
              rationale: "The agent did not submit a valid verdict.",
            }
          : {}),
        engine: "AI_AGENT",
        agent: {
          provider: provider.provider,
          model: provider.model,
          promptVersion: tuning.compactContext
            ? AGENT_PROMPT_VERSION_OPTIMIZED
            : AGENT_PROMPT_VERSION,
          tuning: tuning.name,
        },
        prefetchedCalls: calls.filter((item) => item.by === "SYSTEM").length,
        stageSummary: finalCompletion?.summary ?? null,
        decision: finalCompletion?.decision ?? "UNKNOWN",
        ...(decisionAsProposed ? { decisionAsProposed } : {}),
        nextStepRationale: finalCompletion?.nextStepRationale ?? null,
        endReason,
        toolCalls: calls.slice(0, 60),
        trace: trace.slice(0, 20),
        agentViolations: violations.slice(0, 40),
        actionAssessments: Object.fromEntries(
          [...recorded.values()].map((item) => [
            item.actionId,
            {
              assessment: item.data.assessment,
              evidenceRefs: item.data.evidenceRefs,
            },
          ]),
        ),
        simulatedToolResults: simulated,
        usage: {
          ...usage,
          estimatedCostMicros: estimateCostMicros(usage, provider.rates),
        },
        ...(stage.id === "report_intake"
          ? { senderDomain: addressDomain(context.email.sender) }
          : {}),
      },
    };
  };
}

export function createAgentExecutors(
  stages: PlaybookStageDefinition[],
  provider: AgentModelProvider,
  backend: ExternalToolBackend,
  consent: RunConsent = NO_SUBMISSION_CONSENT,
  tuning: AgentTuning = OPTIMIZED_TUNING,
): Record<string, StageExecutor> {
  return Object.fromEntries(
    stages.map((stage) => [
      stage.id,
      createAgentStageExecutor(
        stage,
        provider,
        backend,
        AGENT_LIMITS,
        consent,
        tuning,
      ),
    ]),
  );
}
