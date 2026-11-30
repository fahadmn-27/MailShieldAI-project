/*
 * MailShield's Gmail security labels (Phase 6.3). Pure logic, no I/O.
 *
 * One severity label at most, plus "Deep Checked" as a separate coverage
 * label. Only MailShield's own labels are ever added or removed.
 */

export const LABEL_PARENT = "MailShield";

export type SeverityKey =
  "LOW_RISK" | "SUSPICIOUS" | "HIGH_RISK" | "MALICIOUS" | "INCONCLUSIVE";
export type LabelKey = SeverityKey | "DEEP_CHECKED";

type Color = { backgroundColor: string; textColor: string };

/**
 * Colours from Gmail's fixed label palette. The documented palette has
 * varied between versions, so each label lists alternatives; if Gmail
 * rejects all of them the label is created without a colour.
 */
export const LABELS: Record<
  LabelKey,
  { name: string; colors: Color[]; description: string }
> = {
  LOW_RISK: {
    name: `${LABEL_PARENT}/Low Risk`,
    colors: [
      { backgroundColor: "#b9e4d0", textColor: "#0b804b" },
      { backgroundColor: "#16a766", textColor: "#ffffff" },
      { backgroundColor: "#16a765", textColor: "#ffffff" },
    ],
    description:
      "No warning signs found. Low risk is not a confirmation of safety.",
  },
  SUSPICIOUS: {
    name: `${LABEL_PARENT}/Suspicious`,
    colors: [
      { backgroundColor: "#ffad47", textColor: "#000000" },
      { backgroundColor: "#ffad46", textColor: "#000000" },
    ],
    description: "Warning signs that deserve care.",
  },
  HIGH_RISK: {
    name: `${LABEL_PARENT}/High Risk`,
    colors: [
      { backgroundColor: "#fb4c2f", textColor: "#ffffff" },
      { backgroundColor: "#f83a22", textColor: "#ffffff" },
    ],
    description: "Strong warning signs.",
  },
  MALICIOUS: {
    name: `${LABEL_PARENT}/Malicious`,
    colors: [
      { backgroundColor: "#ac2b16", textColor: "#ffffff" },
      { backgroundColor: "#cc3a21", textColor: "#ffffff" },
    ],
    description:
      "A Deep Check found confirmed malicious evidence (for example a file or link flagged by a reputation service).",
  },
  INCONCLUSIVE: {
    name: `${LABEL_PARENT}/Inconclusive`,
    colors: [
      { backgroundColor: "#cccccc", textColor: "#434343" },
      { backgroundColor: "#c2c2c2", textColor: "#000000" },
    ],
    description: "Not enough evidence to assess; not a sign of safety.",
  },
  DEEP_CHECKED: {
    name: `${LABEL_PARENT}/Deep Checked`,
    colors: [
      { backgroundColor: "#4a86e8", textColor: "#ffffff" },
      { backgroundColor: "#4986e7", textColor: "#ffffff" },
    ],
    description:
      "A full-content Deep Check was completed (coverage, not severity).",
  },
};

export const LABEL_KEYS = Object.keys(LABELS) as LabelKey[];

/** Labels created by earlier MailShield versions; removed when relabelling. */
export const LEGACY_LABEL_NAMES = [
  "MailShield - Medium Risk",
  "MailShield - High Risk",
];

export type BasicInputForLabel = {
  classification: "HIGH_RISK" | "SUSPICIOUS" | "LOW_RISK" | "INCONCLUSIVE";
} | null;
export type DeepInputForLabel = {
  verdict: "MALICIOUS" | "SUSPICIOUS" | "SPAM_BULK" | "BENIGN" | "INCONCLUSIVE";
  /** True only when the assessment has real (non-simulated) confirmed malicious evidence. */
  confirmedMalicious: boolean;
} | null;

/**
 * Which labels an email should carry.
 * - A Deep Check result always takes precedence over Basic Analysis, so a
 *   stale or newer metadata-only result can never overwrite it.
 * - Malicious requires confirmed malicious evidence from a Deep Check.
 *   Basic Analysis is never Malicious, and never "safe": its best case is
 *   Low Risk.
 * - "Not a threat" marked by the user removes the severity label only.
 */
export function desiredLabels(input: {
  basic: BasicInputForLabel;
  deep: DeepInputForLabel;
  userMarkedNotThreat: boolean;
}): {
  severity: SeverityKey | null;
  deepChecked: boolean;
  basis: "BASIC" | "DEEP_CHECK" | null;
} {
  const deepChecked = input.deep !== null;
  let severity: SeverityKey | null = null;
  let basis: "BASIC" | "DEEP_CHECK" | null = null;
  if (input.deep) {
    basis = "DEEP_CHECK";
    const { verdict, confirmedMalicious } = input.deep;
    severity =
      verdict === "MALICIOUS"
        ? confirmedMalicious
          ? "MALICIOUS"
          : "HIGH_RISK"
        : verdict === "SUSPICIOUS"
          ? "SUSPICIOUS"
          : verdict === "INCONCLUSIVE"
            ? "INCONCLUSIVE"
            : "LOW_RISK"; // BENIGN or SPAM_BULK
  } else if (input.basic) {
    basis = "BASIC";
    severity = input.basic.classification;
  }
  if (input.userMarkedNotThreat) severity = null;
  return { severity, deepChecked, basis };
}

/**
 * Gmail label changes for one message. Only IDs in `mailshieldIds` (and
 * legacy MailShield labels) are ever added or removed; every other label on
 * the message, including the user's own, is left untouched.
 */
export function labelPlan(
  current: string[],
  ids: Partial<Record<LabelKey, string>>,
  legacyIds: string[],
  desired: { severity: SeverityKey | null; deepChecked: boolean },
) {
  const want = new Set<string>();
  if (desired.severity && ids[desired.severity])
    want.add(ids[desired.severity]!);
  if (desired.deepChecked && ids.DEEP_CHECKED) want.add(ids.DEEP_CHECKED);
  const ours = new Set<string>([
    ...(Object.values(ids).filter(Boolean) as string[]),
    ...legacyIds,
  ]);
  return {
    addLabelIds: [...want].filter((id) => !current.includes(id)),
    removeLabelIds: current.filter((id) => ours.has(id) && !want.has(id)),
    keys: [
      ...(desired.severity ? [desired.severity] : []),
      ...(desired.deepChecked ? ["DEEP_CHECKED" as const] : []),
    ],
    allowed: [...ours],
  };
}
