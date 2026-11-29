import type {
  NotApplicableCondition,
  PlaybookStageDefinition,
} from "./definition";

/*
 * Pure state rules for Playbook investigations. The orchestrator persists
 * these decisions; nothing here touches the database or the network, so the
 * ordering, gap, and retry guarantees are unit-tested directly.
 */

export const RUN_STATUSES = [
  "QUEUED",
  "RUNNING",
  "WAITING",
  "COMPLETED",
  "COMPLETED_WITH_GAPS",
  "FAILED",
  "CANCELLED",
] as const;
export type RunStatus = (typeof RUN_STATUSES)[number];

export const STAGE_STATUSES = [
  "PENDING",
  "RUNNING",
  "WAITING_RETRY",
  "WAITING_EXTERNAL",
  "COMPLETED",
  "COMPLETED_WITH_GAPS",
  "FAILED",
  "CANCELLED",
] as const;
export type StageStatus = (typeof STAGE_STATUSES)[number];

export const TERMINAL_RUN_STATUSES: readonly RunStatus[] = [
  "COMPLETED",
  "COMPLETED_WITH_GAPS",
  "FAILED",
  "CANCELLED",
];
const DONE_STAGE_STATUSES: readonly StageStatus[] = [
  "COMPLETED",
  "COMPLETED_WITH_GAPS",
];

export const MAX_STAGE_ATTEMPTS = 3;
/** An AI-driven stage makes several model and tool calls; it must still fit one function invocation. */
export const STAGE_TIMEOUT_MS = 120_000;
/** Longer than a stage can take, so a live worker never loses its lease mid-stage. */
export const LEASE_MS = 180_000;
const RETRY_DELAYS_MS = [60_000, 5 * 60_000, 15 * 60_000];

export type ActionOutcome = "PERFORMED" | "NOT_APPLICABLE" | "NOT_PERFORMED";

/** Why an action was not performed. None of these ever means "safe". */
export const GAP_REASONS = [
  "TOOL_NOT_INTEGRATED",
  "AGENT_NOT_ENABLED",
  "NOT_CONFIGURED",
  "CONSENT_REQUIRED",
  "SERVICE_UNAVAILABLE",
  "RATE_LIMITED",
  "TOOL_ERROR",
  "INPUT_UNAVAILABLE",
  "ACTION_NOT_REPORTED",
  "INVALID_NOT_APPLICABLE",
] as const;
export type GapReason = (typeof GAP_REASONS)[number];

export type ActionResult = {
  actionId: string;
  outcome: ActionOutcome;
  reason?: GapReason;
  summary: string;
  tools?: string[];
  data?: unknown;
};

export type EvidenceObservation =
  "OBSERVED" | "SUSPICIOUS" | "MALICIOUS" | "CLEAN" | "UNKNOWN";

export type EvidenceItem = {
  actionId: string;
  kind: string;
  /** Stable identity of the indicator (e.g. "ip:203.0.113.5") so the risk engine can count it once. */
  dedupKey: string;
  value: string;
  observation: EvidenceObservation;
  source: string;
  detail?: unknown;
};

export type StageFacts = Partial<Record<NotApplicableCondition, boolean>>;

export type StageExecutionResult = {
  actions: ActionResult[];
  evidence: EvidenceItem[];
  output: Record<string, unknown>;
  facts?: StageFacts;
};

export type CoverageGap = {
  stageId: string;
  actionId: string;
  mandatory: boolean;
  reason: GapReason;
  summary: string;
};

export type StageEvaluation = {
  status: "COMPLETED" | "COMPLETED_WITH_GAPS";
  actions: ActionResult[];
  gaps: CoverageGap[];
  violations: string[];
};

/**
 * Enforces a stage's completion conditions. Every defined action must be
 * accounted for; an unreported action becomes a coverage gap; "not
 * applicable" is accepted only when the definition allows it and the stage
 * proved the matching fact. Mandatory gaps mark the stage as incomplete
 * coverage, never as clean.
 */
export function evaluateStage(
  stage: PlaybookStageDefinition,
  result: StageExecutionResult,
): StageEvaluation {
  const violations: string[] = [];
  const known = new Set(stage.requiredActions.map((action) => action.id));
  const reported = new Map<string, ActionResult>();
  for (const action of result.actions) {
    if (!known.has(action.actionId)) {
      violations.push(`Unknown action ${action.actionId} was ignored.`);
      continue;
    }
    if (reported.has(action.actionId)) {
      violations.push(`Action ${action.actionId} was reported twice.`);
      continue;
    }
    reported.set(action.actionId, action);
  }
  for (const item of result.evidence)
    if (!known.has(item.actionId))
      violations.push(`Evidence cites unknown action ${item.actionId}.`);

  const actions: ActionResult[] = [];
  const gaps: CoverageGap[] = [];
  for (const definition of stage.requiredActions) {
    let action = reported.get(definition.id);
    if (!action) {
      action = {
        actionId: definition.id,
        outcome: "NOT_PERFORMED",
        reason: "ACTION_NOT_REPORTED",
        summary: "The stage did not report this action.",
      };
    } else if (action.outcome === "NOT_APPLICABLE") {
      const condition = definition.notApplicableWhen;
      if (!condition || result.facts?.[condition] !== true) {
        violations.push(
          `Action ${definition.id} claimed not applicable without a supporting fact.`,
        );
        action = {
          ...action,
          outcome: "NOT_PERFORMED",
          reason: "INVALID_NOT_APPLICABLE",
        };
      }
    } else if (action.outcome === "NOT_PERFORMED" && !action.reason) {
      action = { ...action, reason: "TOOL_ERROR" };
    }
    actions.push(action);
    if (action.outcome === "NOT_PERFORMED")
      gaps.push({
        stageId: stage.id,
        actionId: definition.id,
        mandatory: definition.mandatory,
        reason: action.reason!,
        summary: action.summary,
      });
  }
  const mandatoryGap = gaps.some((gap) => gap.mandatory);
  return {
    status: mandatoryGap ? "COMPLETED_WITH_GAPS" : "COMPLETED",
    actions,
    gaps,
    violations,
  };
}

export function isStageDone(status: StageStatus) {
  return DONE_STAGE_STATUSES.includes(status);
}
export function isRunTerminal(status: RunStatus) {
  return TERMINAL_RUN_STATUSES.includes(status);
}

/**
 * Returns the only stage allowed to run next. Stages run strictly by
 * ordinal: a stage is eligible only when every earlier stage is done, so no
 * mandatory stage can be skipped. Returns null when all stages are done.
 */
export function nextRunnableStage<
  T extends { ordinal: number; status: StageStatus },
>(stages: T[]): T | null {
  const ordered = [...stages].sort((a, b) => a.ordinal - b.ordinal);
  ordered.forEach((stage, index) => {
    if (stage.ordinal !== index + 1) throw new Error("PLAYBOOK_STAGE_MISSING");
  });
  for (const stage of ordered) {
    if (isStageDone(stage.status)) continue;
    if (stage.status === "FAILED" || stage.status === "CANCELLED")
      throw new Error("PLAYBOOK_STAGE_BLOCKED");
    const earlier = ordered.filter((other) => other.ordinal < stage.ordinal);
    if (!earlier.every((other) => isStageDone(other.status)))
      throw new Error("PLAYBOOK_ORDER_VIOLATION");
    return stage;
  }
  return null;
}

export function finalRunStatus(
  stages: { status: StageStatus }[],
): "COMPLETED" | "COMPLETED_WITH_GAPS" {
  if (!stages.every((stage) => isStageDone(stage.status)))
    throw new Error("PLAYBOOK_NOT_FINISHED");
  return stages.some((stage) => stage.status === "COMPLETED_WITH_GAPS")
    ? "COMPLETED_WITH_GAPS"
    : "COMPLETED";
}

export function retryDelayMs(attempt: number) {
  return RETRY_DELAYS_MS[
    Math.min(Math.max(attempt, 1), RETRY_DELAYS_MS.length) - 1
  ];
}

/** After a failed attempt: retry later, or fail the stage (and the run) for good. */
export function afterFailedAttempt(
  attempts: number,
  maxAttempts: number,
  now: Date,
) {
  if (attempts >= maxAttempts)
    return { status: "FAILED" as const, nextAttemptAt: null };
  return {
    status: "WAITING_RETRY" as const,
    nextAttemptAt: new Date(now.getTime() + retryDelayMs(attempts)),
  };
}

export const VERDICTS = [
  "BENIGN",
  "SPAM_BULK",
  "MALICIOUS_PHISHING",
  "INCONCLUSIVE",
  "UNDETERMINED",
  "INCOMPLETE",
] as const;
export type Verdict = (typeof VERDICTS)[number];

/**
 * A clean verdict requires full mandatory coverage. If any mandatory action
 * was not performed (tool down, not configured, consent missing...), BENIGN
 * is downgraded to INCONCLUSIVE. Missing evidence is never treated as safe.
 */
export function guardVerdict(
  verdict: Verdict,
  mandatoryGapCount: number,
): Verdict {
  if (verdict === "BENIGN" && mandatoryGapCount > 0) return "INCONCLUSIVE";
  return verdict;
}

export type SecurityCoverage = {
  /** Mandatory gaps in verdict-relevant stages (evidence gathering and the verdict). */
  securityGaps: CoverageGap[];
  /** Evidence keys whose result is UNKNOWN (e.g. a reputation lookup with no verdict). */
  unknownEvidence: string[];
  /** Mandatory gaps in documentation stages after the verdict. Reported, never used for the verdict. */
  documentationGaps: CoverageGap[];
};

export function securityCoverage(
  stages: {
    stageId: string;
    gaps: CoverageGap[];
    evidence: { dedupKey: string; observation: string }[];
  }[],
  verdictRelevant: Set<string>,
): SecurityCoverage {
  const relevant = stages.filter((stage) => verdictRelevant.has(stage.stageId));
  const documentation = stages.filter(
    (stage) => !verdictRelevant.has(stage.stageId),
  );
  return {
    securityGaps: relevant.flatMap((stage) =>
      stage.gaps.filter((gap) => gap.mandatory),
    ),
    unknownEvidence: [
      ...new Set(
        relevant.flatMap((stage) =>
          stage.evidence
            .filter((item) => item.observation === "UNKNOWN")
            .map((item) => item.dedupKey),
        ),
      ),
    ],
    documentationGaps: documentation.flatMap((stage) =>
      stage.gaps.filter((gap) => gap.mandatory),
    ),
  };
}

/**
 * The security-verdict guard. BENIGN requires complete, verified security
 * coverage: any mandatory gap in an evidence or verdict stage, or any
 * UNKNOWN security result, turns it into INCONCLUSIVE. Documentation gaps
 * after the verdict are deliberately not part of this decision.
 */
export function guardSecurityVerdict(
  verdict: Verdict,
  coverage: SecurityCoverage,
): Verdict {
  if (verdict !== "BENIGN") return verdict;
  return coverage.securityGaps.length || coverage.unknownEvidence.length
    ? "INCONCLUSIVE"
    : "BENIGN";
}

/** Error codes are stored and shown; free text could contain email content, so it is replaced. */
export function safeErrorCode(error: unknown) {
  const message = error instanceof Error ? error.message : "";
  return /^[A-Z][A-Z0-9_]{2,63}$/.test(message)
    ? message
    : "STAGE_EXECUTION_ERROR";
}

export function withTimeout<T>(work: Promise<T>, ms: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  return Promise.race([
    work,
    new Promise<T>((_, reject) => {
      timer = setTimeout(() => reject(new Error("STAGE_TIMEOUT")), ms);
    }),
  ]).finally(() => clearTimeout(timer));
}

/** Keeps stored JSON bounded so a hostile email cannot bloat investigation records. */
export function boundJson<T>(
  value: T,
  maxBytes = 64 * 1024,
): T | { truncated: true; bytes: number } {
  const bytes = Buffer.byteLength(JSON.stringify(value ?? null));
  return bytes <= maxBytes ? value : { truncated: true, bytes };
}
