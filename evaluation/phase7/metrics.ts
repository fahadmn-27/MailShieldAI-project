/*
 * Phase 7 evaluation metrics (pure). Definitions follow
 * evaluation/datasets/phase7/README.md:
 * - Primary binary task "phishing detection": positive = PHISHING,
 *   negative = LEGITIMATE + SPAM_BULK. Predicted positive = the user is
 *   warned (MALICIOUS or SUSPICIOUS). INCONCLUSIVE is an abstention and
 *   counts as NOT detected / NOT flagged (strict view).
 * - SUSPICIOUS and AMBIGUOUS cases are reported separately and in the
 *   multiclass confusion matrix; none are excluded.
 */
import type { DatasetEmail, Label } from "./kit";

/** What an engine said, mapped to a common vocabulary. */
export type Prediction =
  "PHISHING" | "SUSPICIOUS" | "SPAM_BULK" | "LEGITIMATE" | "INCONCLUSIVE";
export const PREDICTIONS: Prediction[] = [
  "PHISHING",
  "SUSPICIOUS",
  "SPAM_BULK",
  "LEGITIMATE",
  "INCONCLUSIVE",
];
export const LABELS: Label[] = [
  "PHISHING",
  "SUSPICIOUS",
  "SPAM_BULK",
  "LEGITIMATE",
  "AMBIGUOUS",
];

/** The fields of an email the metrics use (Phase 7 and Phase 7b records). */
export type RowEmail = Pick<
  DatasetEmail,
  "id" | "label" | "acceptable" | "family" | "techniques"
> & { language: string };
export type Row = { email: RowEmail; prediction: Prediction };

const warns = (p: Prediction) => p === "PHISHING" || p === "SUSPICIOUS";

/** Wilson score interval (95%) for a proportion. */
export function wilson(successes: number, total: number) {
  if (!total) return null;
  const z = 1.96;
  const p = successes / total;
  const denominator = 1 + (z * z) / total;
  const centre = p + (z * z) / (2 * total);
  const margin =
    z * Math.sqrt((p * (1 - p)) / total + (z * z) / (4 * total * total));
  return {
    low: Number(((centre - margin) / denominator).toFixed(4)),
    high: Number(((centre + margin) / denominator).toFixed(4)),
  };
}
const ratio = (a: number, b: number) => (b ? Number((a / b).toFixed(4)) : null);

export function binary(
  rows: Row[],
  positive: (label: Label) => boolean,
  negative: (label: Label) => boolean,
) {
  let tp = 0,
    fp = 0,
    tn = 0,
    fn = 0,
    abstainPositive = 0,
    abstainNegative = 0;
  for (const { email, prediction } of rows) {
    const flagged = warns(prediction);
    if (positive(email.label)) {
      if (flagged) tp++;
      else fn++;
      if (prediction === "INCONCLUSIVE") abstainPositive++;
    } else if (negative(email.label)) {
      if (flagged) fp++;
      else tn++;
      if (prediction === "INCONCLUSIVE") abstainNegative++;
    }
  }
  const n = tp + fp + tn + fn;
  const precision = ratio(tp, tp + fp);
  const recall = ratio(tp, tp + fn);
  return {
    n,
    tp,
    fp,
    tn,
    fn,
    accuracy: ratio(tp + tn, n),
    precision,
    recall,
    f1:
      precision !== null && recall !== null && precision + recall > 0
        ? Number(((2 * precision * recall) / (precision + recall)).toFixed(4))
        : null,
    falsePositiveRate: ratio(fp, fp + tn),
    falseNegativeRate: ratio(fn, fn + tp),
    abstentionRate: ratio(abstainPositive + abstainNegative, n),
    abstainedOnPositives: abstainPositive,
    abstainedOnNegatives: abstainNegative,
    ci95: {
      accuracy: wilson(tp + tn, n),
      precision: wilson(tp, tp + fp),
      recall: wilson(tp, tp + fn),
      falsePositiveRate: wilson(fp, fp + tn),
    },
  };
}

export const isPhishing = (label: Label) => label === "PHISHING";
export const isNegative = (label: Label) =>
  label === "LEGITIMATE" || label === "SPAM_BULK";
export const isThreat = (label: Label) =>
  label === "PHISHING" || label === "SUSPICIOUS";

export function confusion(rows: Row[]) {
  const matrix: Record<string, Record<string, number>> = {};
  for (const label of LABELS)
    matrix[label] = Object.fromEntries(PREDICTIONS.map((p) => [p, 0]));
  for (const { email, prediction } of rows) matrix[email.label][prediction]++;
  return matrix;
}

/** Per-class precision/recall/F1 for the four decidable classes (AMBIGUOUS has no single answer). */
export function multiclass(rows: Row[]) {
  const classes: (Label & Prediction)[] = [
    "PHISHING",
    "SUSPICIOUS",
    "SPAM_BULK",
    "LEGITIMATE",
  ];
  const decidable = rows.filter((row) => row.email.label !== "AMBIGUOUS");
  const perClass = Object.fromEntries(
    classes.map((label) => {
      const tp = decidable.filter(
        (row) => row.email.label === label && row.prediction === label,
      ).length;
      const predicted = decidable.filter(
        (row) => row.prediction === label,
      ).length;
      const actual = decidable.filter(
        (row) => row.email.label === label,
      ).length;
      const precision = ratio(tp, predicted);
      const recall = ratio(tp, actual);
      return [
        label,
        {
          support: actual,
          precision,
          recall,
          f1:
            precision !== null && recall !== null && precision + recall > 0
              ? Number(
                  ((2 * precision * recall) / (precision + recall)).toFixed(4),
                )
              : 0,
        },
      ];
    }),
  );
  const macroF1 = Number(
    (
      Object.values(perClass).reduce(
        (total, item) => total + (item.f1 ?? 0),
        0,
      ) / classes.length
    ).toFixed(4),
  );
  return {
    exactMatchAccuracy: ratio(
      decidable.filter((row) => row.email.label === row.prediction).length,
      decidable.length,
    ),
    macroF1,
    perClass,
  };
}

export function secondary(rows: Row[]) {
  const suspicious = rows.filter((row) => row.email.label === "SUSPICIOUS");
  const ambiguous = rows.filter((row) => row.email.label === "AMBIGUOUS");
  const acceptable = ambiguous.filter((row) =>
    (row.email.acceptable ?? []).includes(row.prediction),
  );
  return {
    suspiciousWarningRate: ratio(
      suspicious.filter((row) => warns(row.prediction)).length,
      suspicious.length,
    ),
    ambiguousAcceptableRate: ratio(acceptable.length, ambiguous.length),
    ambiguousConfidentlyBenign: ambiguous.filter(
      (row) =>
        row.prediction === "LEGITIMATE" || row.prediction === "SPAM_BULK",
    ).length,
    ambiguousConfidentlyMalicious: ambiguous.filter(
      (row) => row.prediction === "PHISHING",
    ).length,
    overallAbstentionRate: ratio(
      rows.filter((row) => row.prediction === "INCONCLUSIVE").length,
      rows.length,
    ),
  };
}

/** Recall and false-positive rate averaged over template families (each family counts once). */
export function familyWeighted(rows: Row[]) {
  const byFamily = new Map<string, Row[]>();
  for (const row of rows)
    byFamily.set(row.email.family, [
      ...(byFamily.get(row.email.family) ?? []),
      row,
    ]);
  const recalls: number[] = [];
  const fprs: number[] = [];
  for (const items of byFamily.values()) {
    const label = items[0].email.label;
    const share =
      items.filter((row) => warns(row.prediction)).length / items.length;
    if (isPhishing(label)) recalls.push(share);
    if (isNegative(label)) fprs.push(share);
  }
  const mean = (values: number[]) =>
    values.length
      ? Number((values.reduce((a, b) => a + b, 0) / values.length).toFixed(4))
      : null;
  return {
    phishingFamilies: recalls.length,
    negativeFamilies: fprs.length,
    recall: mean(recalls),
    falsePositiveRate: mean(fprs),
  };
}

export function breakdown(rows: Row[], key: (row: Row) => string[]) {
  const groups = new Map<string, Row[]>();
  for (const row of rows)
    for (const value of key(row))
      groups.set(value, [...(groups.get(value) ?? []), row]);
  return Object.fromEntries(
    [...groups.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([value, items]) => [
        value,
        {
          n: items.length,
          phishingRecall: ratio(
            items.filter(
              (r) => isPhishing(r.email.label) && warns(r.prediction),
            ).length,
            items.filter((r) => isPhishing(r.email.label)).length,
          ),
          negativeFlagRate: ratio(
            items.filter(
              (r) => isNegative(r.email.label) && warns(r.prediction),
            ).length,
            items.filter((r) => isNegative(r.email.label)).length,
          ),
        },
      ]),
  );
}

export const TARGETS = {
  accuracy: 0.9,
  precision: 0.9,
  recall: 0.95,
  f1: 0.92,
  falsePositiveRate: 0.05,
  falseNegativeRate: 0.05,
};

export function targetCheck(result: ReturnType<typeof binary>) {
  const check = (value: number | null, target: number, higher: boolean) =>
    value === null
      ? "n/a"
      : (higher ? value >= target : value <= target)
        ? "met"
        : "NOT met";
  return {
    accuracy: check(result.accuracy, TARGETS.accuracy, true),
    precision: check(result.precision, TARGETS.precision, true),
    recall: check(result.recall, TARGETS.recall, true),
    f1: check(result.f1, TARGETS.f1, true),
    falsePositiveRate: check(
      result.falsePositiveRate,
      TARGETS.falsePositiveRate,
      false,
    ),
    falseNegativeRate: check(
      result.falseNegativeRate,
      TARGETS.falseNegativeRate,
      false,
    ),
  };
}
