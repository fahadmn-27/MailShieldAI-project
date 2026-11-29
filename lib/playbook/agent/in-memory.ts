import { PHISHING_PLAYBOOK, verdictRelevantStageIds } from "../definition";
import {
  evaluateStage,
  guardSecurityVerdict,
  securityCoverage,
  type StageEvaluation,
  type Verdict,
} from "../state";
import type {
  InvestigationContext,
  PriorStage,
  StageExecutor,
} from "../stages";

/*
 * Runs a full investigation in memory with the same stage order, completion
 * rules, and verdict guard as the orchestrator, but without a database.
 * Used by the evaluation harness and the example investigation.
 */
export type InMemoryStage = PriorStage & {
  violations: string[];
  evaluation: StageEvaluation;
};

export async function runInvestigationInMemory(
  base: Omit<InvestigationContext, "priorStages" | "recordEvent">,
  executors: Record<string, StageExecutor>,
) {
  const stages: InMemoryStage[] = [];
  const events: {
    stageId: string;
    type: string;
    actor: string;
    detail: Record<string, unknown>;
  }[] = [];
  const started = Date.now();
  for (const stage of PHISHING_PLAYBOOK.stages) {
    const result = await executors[stage.id]({
      ...base,
      priorStages: stages,
      recordEvent: (type, actor, detail) =>
        events.push({ stageId: stage.id, type, actor, detail }),
    });
    const evaluation = evaluateStage(stage, result);
    stages.push({
      stageId: stage.id,
      status: evaluation.status,
      output: result.output,
      gaps: evaluation.gaps,
      actions: evaluation.actions,
      evidence: result.evidence.map((item) => ({
        ...item,
        simulated: Boolean(
          (item.detail as { simulated?: boolean } | undefined)?.simulated,
        ),
      })),
      violations: evaluation.violations,
      evaluation,
    });
  }
  const proposed = ((
    stages.find((item) => item.stageId === "verdict")?.output as
      { classification?: Verdict } | undefined
  )?.classification ?? "UNDETERMINED") as Verdict;
  const mandatoryGaps = stages
    .flatMap((item) => item.gaps)
    .filter((gap) => gap.mandatory);
  const coverage = securityCoverage(
    stages,
    verdictRelevantStageIds(PHISHING_PLAYBOOK),
  );
  return {
    stages,
    events,
    proposedVerdict: proposed,
    verdict: guardSecurityVerdict(proposed, coverage),
    coverage,
    mandatoryGaps,
    durationMs: Date.now() - started,
  };
}
