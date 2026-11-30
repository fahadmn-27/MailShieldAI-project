/* Pure (no content, no AI): usable by automatic label syncs. */
/*
 * What a Deep Check has achieved for one email (Phase 6.4 review). Pure.
 *
 * "Deep Checked" (badge and Gmail label) means every security check and the
 * verdict are complete: a Playbook run published its validated verdict, or
 * the Deep Check was Behavioral-only because the Playbook is not enabled.
 * A run still in progress, or one that failed before its verdict, never
 * counts as Deep Checked, even if the Behavioral AI already finished.
 */

export type DeepCheckState =
  | "NONE"
  | "IN_PROGRESS"
  | "VERDICT_READY"
  | "COMPLETE"
  | "DOCS_INCOMPLETE"
  | "INCOMPLETE";

export type RunForState = {
  status: string;
  verdictAt: Date | string | null;
  activeKey: string | null;
};

const FINISHED = ["COMPLETED", "COMPLETED_WITH_GAPS"];

function stateOfRun(run: RunForState): DeepCheckState {
  if (run.activeKey) return run.verdictAt ? "VERDICT_READY" : "IN_PROGRESS";
  if (FINISHED.includes(run.status)) return "COMPLETE";
  if (run.status === "FAILED" || run.status === "CANCELLED")
    return run.verdictAt ? "DOCS_INCOMPLETE" : "INCOMPLETE";
  return "IN_PROGRESS";
}

/**
 * @param runs the email's Playbook runs, newest first
 * @param behavioralReport whether a Behavioral AI report exists
 */
export function deepCheckState(
  runs: RunForState[],
  behavioralReport: boolean,
): {
  /** What the newest Deep Check is doing or did (for the badge). */
  state: DeepCheckState;
  /** Whether some Deep Check completed every security check and the verdict. */
  deepChecked: boolean;
} {
  const verdictReached = runs.some(
    (run) => FINISHED.includes(run.status) || Boolean(run.verdictAt),
  );
  const deepChecked = runs.length ? verdictReached : behavioralReport;
  if (!runs.length)
    return { state: behavioralReport ? "COMPLETE" : "NONE", deepChecked };
  const latest = stateOfRun(runs[0]);
  // A newer run that failed before its verdict does not erase an earlier
  // complete Deep Check.
  if (latest === "INCOMPLETE" && verdictReached)
    return { state: "COMPLETE", deepChecked };
  return { state: latest, deepChecked };
}

export const DEEP_CHECK_STATE_TEXT: Record<DeepCheckState, string> = {
  NONE: "No Deep Check yet",
  IN_PROGRESS: "Deep Check in progress",
  VERDICT_READY: "Verdict ready · report in progress",
  COMPLETE: "Deep Checked",
  DOCS_INCOMPLETE: "Deep Checked · report incomplete",
  INCOMPLETE: "Deep Check did not finish",
};
