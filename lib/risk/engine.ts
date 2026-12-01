import {
  BEHAVIORAL_CAP,
  BEHAVIORAL_CONFIDENCE_FACTOR,
  COMPLETENESS_PENALTIES,
  CONFIDENCE_MAX,
  CONFIDENCE_MEANING,
  CONFIRMED_FLOOR,
  SCORE_MEANING,
  SHARED_EVIDENCE_CREDIT,
  CONFIRMED_FLOOR_MULTI,
  FAMILY_CAPS,
  RISK_ENGINE_VERSION,
  STATIC_HIGH_WEIGHTS,
  THRESHOLDS,
  TIER_RANK,
  WEIGHTS,
  hostOf,
  mapRule,
  type Family,
  type Tier,
} from "./rules";

/*
 * Deterministic, explainable correlation of the three analysis engines.
 * Pure function: no database, network, model calls, or clock. See
 * docs/risk-engine.md for the rules this implements.
 */

/* ---------- Inputs (normalized from each engine's stored results) ---------- */

export type BehavioralInput = {
  classification: string;
  aiScore: number;
  confidence: "LOW" | "MEDIUM" | "HIGH";
  evidence: { source: string; label: string; exactValue: string }[];
  humanReviewRecommended: boolean;
  userMarkedNotThreat: boolean;
  reportVersion?: number;
};
export type IndicatorInput = {
  findings: {
    checkId: string;
    severity: "LOW" | "MEDIUM" | "HIGH";
    supportingValue: string;
  }[];
  /** Findings from the stored report, or recomputed locally when no report exists. */
  origin: "REPORT" | "RECOMPUTED";
};
export type PlaybookInput = {
  runId: string;
  status: string;
  /**
   * risk-1.3.0: the run's validated verdict was published when its verdict
   * stage completed (every evidence and verdict stage done); only the
   * documentation stage may still be running or may have failed.
   */
  verdictPublished?: boolean;
  verdict: string | null;
  confidence: string | null;
  evidence: {
    dedupKey: string;
    kind: string;
    value: string;
    observation: string;
    source: string;
    simulated: boolean;
  }[];
  securityGaps: string[];
  unknownEvidence: string[];
  documentationGaps: string[];
};
export type RiskInput = {
  /**
   * What the inputs covered: METADATA_ONLY when no engine read the email's
   * content (no Behavioral report, no finished Playbook), CONTENT_ANALYZED
   * otherwise. Reported in the output so preliminary results stay distinct.
   */
  coverage?: "METADATA_ONLY" | "CONTENT_ANALYZED";
  behavioral: BehavioralInput | null;
  indicator: IndicatorInput | null;
  playbook: PlaybookInput | null;
  attachments: { fileName: string; sha256: string | null }[];
};

/* ---------- Output ---------- */

export type EvidenceClass =
  | "CONFIRMED_MALICIOUS"
  | "SUSPICIOUS"
  | "BENIGN_SIGNAL"
  | "NEUTRAL"
  | "UNKNOWN"
  | "MISSING_CHECK";
export type Stance =
  | "MALICIOUS"
  | "SUSPICIOUS"
  | "SPAM"
  | "BENIGN"
  | "UNCERTAIN"
  | "NO_FINDINGS"
  | "NOT_RUN";
export type EngineName = "behavioral" | "indicator" | "playbook";

export type RiskEvidence = {
  key: string;
  family: Family | null;
  class: EvidenceClass;
  label: string;
  value: string;
  tier: Tier | null;
  weight: number;
  simulated: boolean;
  /** Every engine and reference that reported this fact (duplicates merged). */
  sources: { engine: EngineName; ref: string; tier: Tier | null }[];
};

export type RiskConflict = {
  type: "ENGINE_VERDICT" | "AUTHENTICATION" | "URL_REPUTATION";
  between: string[];
  description: string;
  resolution: string;
  resolved: boolean;
};

export type RiskAssessment = {
  version: string;
  score: number;
  level: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  verdict: "MALICIOUS" | "SUSPICIOUS" | "SPAM_BULK" | "BENIGN" | "INCONCLUSIVE";
  /** The score is a severity index, not a probability of phishing. */
  scoreMeaning: string;
  coverage: "METADATA_ONLY" | "CONTENT_ANALYZED";
  confidence: {
    /** 0 to CONFIDENCE_MAX; a heuristic rating, never a calibrated probability. */
    score: number;
    level: "LOW" | "MEDIUM" | "HIGH";
    kind: "HEURISTIC_EVIDENCE_STRENGTH";
    meaning: string;
    factors: string[];
  };
  completeness: {
    score: number;
    level: "COMPLETE" | "PARTIAL" | "MINIMAL";
    missingChecks: string[];
    unknownResults: string[];
  };
  engines: Record<
    EngineName,
    { stance: Stance; detail: Record<string, unknown> }
  >;
  evidence: RiskEvidence[];
  families: { family: Family; combined: number; cap: number; items: number }[];
  behavioralTerm: number;
  conflicts: RiskConflict[];
  humanReviewRecommended: boolean;
  userCorrection: boolean;
  explanation: string[];
};

/* ---------- Engine stances ---------- */

const MALICIOUS_CLASSES = new Set([
  "PHISHING",
  "IMPERSONATION",
  "SCAM",
  "MALWARE_RELATED",
]);
function behavioralStance(input: BehavioralInput | null): Stance {
  if (!input) return "NOT_RUN";
  if (MALICIOUS_CLASSES.has(input.classification)) return "MALICIOUS";
  if (input.classification === "SUSPICIOUS") return "SUSPICIOUS";
  if (input.classification === "SPAM") return "SPAM";
  if (input.classification === "LEGITIMATE") return "BENIGN";
  return "UNCERTAIN";
}
function indicatorStance(input: IndicatorInput | null): Stance {
  if (!input) return "NOT_RUN";
  return input.findings.some((item) => item.severity !== "LOW")
    ? "SUSPICIOUS"
    : "NO_FINDINGS";
}
function playbookStance(input: PlaybookInput | null): Stance {
  if (
    !input ||
    (!["COMPLETED", "COMPLETED_WITH_GAPS"].includes(input.status) &&
      !input.verdictPublished)
  )
    return "NOT_RUN";
  switch (input.verdict) {
    case "MALICIOUS_PHISHING":
      return "MALICIOUS";
    case "SPAM_BULK":
      return "SPAM";
    case "BENIGN":
      return "BENIGN";
    default:
      return "UNCERTAIN";
  }
}
const RISKY: Stance[] = ["MALICIOUS", "SUSPICIOUS"];

/* ---------- Evidence normalization and de-duplication ---------- */

type Candidate = Omit<RiskEvidence, "sources"> & {
  source: RiskEvidence["sources"][number];
  severityRank: number;
};
const CLASS_RANK: Record<EvidenceClass, number> = {
  CONFIRMED_MALICIOUS: 6,
  SUSPICIOUS: 5,
  UNKNOWN: 4,
  BENIGN_SIGNAL: 3,
  NEUTRAL: 2,
  MISSING_CHECK: 1,
};

function reputationClass(
  verdict: string,
  kind: "file" | "url" | "ip" | "domain" | "sandbox",
  simulated: boolean,
): { cls: EvidenceClass; weight: number } {
  if (verdict === "MALICIOUS") {
    if (simulated)
      return { cls: "SUSPICIOUS", weight: WEIGHTS.simulated_malicious };
    if (kind === "ip")
      return { cls: "SUSPICIOUS", weight: WEIGHTS["ip:reputation_malicious"] };
    // A flagged sender domain is a strong signal but not a confirmation:
    // the domain may be spoofed or shared.
    if (kind === "domain")
      return {
        cls: "SUSPICIOUS",
        weight: WEIGHTS["domain:reputation_malicious"],
      };
    return { cls: "CONFIRMED_MALICIOUS", weight: 1 };
  }
  if (verdict === "SUSPICIOUS")
    return {
      cls: "SUSPICIOUS",
      weight:
        kind === "ip"
          ? WEIGHTS["ip:reputation_suspicious"]
          : kind === "domain"
            ? WEIGHTS["domain:reputation_suspicious"]
            : kind === "url"
              ? WEIGHTS["url:reputation_suspicious"]
              : WEIGHTS["attachment:reputation_suspicious"],
    };
  if (verdict === "CLEAN") return { cls: "BENIGN_SIGNAL", weight: 0 };
  if (verdict === "NO_REPORTED_ABUSE" || verdict === "LOW_RISK")
    return { cls: "NEUTRAL", weight: 0 };
  return { cls: "UNKNOWN", weight: 0 };
}

function collectCandidates(input: RiskInput): Candidate[] {
  const byName = new Map(
    input.attachments.map((item) => [
      item.fileName.trim().toLowerCase(),
      item.sha256,
    ]),
  );
  const attachmentId = (name: string) => {
    const sha = byName.get(name.trim().toLowerCase());
    return sha ? sha : `name:${name.trim().toLowerCase().slice(0, 120)}`;
  };
  const out: Candidate[] = [];
  const add = (candidate: Omit<Candidate, "severityRank">) =>
    out.push({ ...candidate, severityRank: CLASS_RANK[candidate.class] });

  const ruleCandidate = (
    engine: EngineName,
    ref: string,
    checkId: string,
    supportingValue: string,
    severity?: string,
  ) => {
    if (checkId.startsWith("authentication.")) {
      const method = checkId.split(".")[1].replace("_failure", "") as
        "spf" | "dkim" | "dmarc";
      add({
        key: `auth:${method}`,
        family: "authentication",
        class: "SUSPICIOUS",
        label: `${method.toUpperCase()} reported as failing (unverified header)`,
        value: "FAIL",
        tier: "REPORTED",
        weight: WEIGHTS[`auth:${method}:reported_fail`],
        simulated: false,
        source: { engine, ref, tier: "REPORTED" },
      });
      return;
    }
    const mapped = mapRule(checkId, supportingValue, attachmentId);
    if (!mapped) return;
    const suspicious = severity !== "LOW";
    add({
      key: mapped.key,
      family: mapped.family,
      class: suspicious ? "SUSPICIOUS" : "NEUTRAL",
      label: mapped.label,
      value: supportingValue.slice(0, 200),
      tier: "RULE",
      weight: suspicious ? WEIGHTS[mapped.weightKey] : 0,
      simulated: false,
      source: { engine, ref, tier: "RULE" },
    });
  };

  for (const finding of input.indicator?.findings ?? [])
    ruleCandidate(
      "indicator",
      `rule:${finding.checkId}`,
      finding.checkId,
      finding.supportingValue,
      finding.severity,
    );

  for (const item of input.playbook?.evidence ?? []) {
    const ref = item.dedupKey;
    const simulated = item.simulated;
    const match = /^(\w+):(.*)$/.exec(ref);
    const prefix = match?.[1] ?? "";
    const rest = match?.[2] ?? "";
    if (prefix === "rule") {
      const [checkId, ...suffix] = rest.split(":");
      ruleCandidate(
        "playbook",
        ref,
        checkId,
        suffix.length ? suffix.join(":") : item.value,
        item.observation === "OBSERVED" ? "LOW" : "MEDIUM",
      );
    } else if (prefix === "header") {
      const map: Record<string, keyof typeof WEIGHTS> = {
        reply_to_domain_mismatch: "identity:reply_to_mismatch",
        return_path_domain_mismatch: "identity:return_path_mismatch",
        no_received_chain: "identity:no_received_chain",
      };
      const weightKey = map[rest];
      if (weightKey)
        add({
          key: weightKey,
          family: "identity",
          class: "SUSPICIOUS",
          label: item.value.slice(0, 160),
          value: item.value.slice(0, 200),
          tier: "LOCAL_ANALYSIS",
          weight: WEIGHTS[weightKey],
          simulated,
          source: { engine: "playbook", ref, tier: "LOCAL_ANALYSIS" },
        });
    } else if (prefix === "auth" || prefix === "authverify") {
      const method = rest as "spf" | "dkim" | "dmarc";
      const verified = prefix === "authverify";
      const tier: Tier = verified ? "VERIFIED" : "REPORTED";
      const value = item.value;
      let cls: EvidenceClass;
      let weight = 0;
      if (value === "FAIL") {
        cls = "SUSPICIOUS";
        weight =
          WEIGHTS[`auth:${method}:${verified ? "verified" : "reported"}_fail`];
      } else if (value === "PASS") cls = verified ? "BENIGN_SIGNAL" : "NEUTRAL";
      else if (value === "UNKNOWN") cls = verified ? "UNKNOWN" : "NEUTRAL";
      else cls = "NEUTRAL"; // NONE / VERIFIED_ABSENCE: confirmed missing, not a pass
      add({
        key: `auth:${method}`,
        family: "authentication",
        class: cls,
        label: `${method.toUpperCase()} ${verified ? "verified" : "reported"}: ${value}`,
        value,
        tier,
        weight,
        simulated,
        source: { engine: "playbook", ref, tier },
      });
    } else if (prefix === "domainrep") {
      const { cls, weight } = reputationClass(item.value, "domain", simulated);
      add({
        key: `domain:${rest.toLowerCase()}:reputation`,
        family: "domain",
        class: cls,
        label: `Domain reputation via ${item.source}: ${item.value}`,
        value: item.value,
        tier: "EXTERNAL",
        weight,
        simulated,
        source: { engine: "playbook", ref, tier: "EXTERNAL" },
      });
    } else if (
      prefix === "iprep" ||
      prefix === "urlrep" ||
      prefix === "filerep" ||
      prefix === "sandbox"
    ) {
      const kind =
        prefix === "iprep"
          ? "ip"
          : prefix === "urlrep"
            ? "url"
            : prefix === "sandbox"
              ? "sandbox"
              : "file";
      const { cls, weight } = reputationClass(item.value, kind, simulated);
      const key =
        kind === "ip"
          ? `ip:${rest}:reputation`
          : kind === "url"
            ? `url:${hostOf(rest)}:reputation`
            : kind === "sandbox"
              ? `file:${rest}:sandbox`
              : `file:${rest}:reputation`;
      add({
        key,
        family: kind === "ip" ? "ip" : kind === "url" ? "url" : "attachment",
        class: cls,
        label: `${kind === "ip" ? "IP" : kind === "url" ? "URL" : kind === "sandbox" ? "Sandbox" : "File"} reputation via ${item.source}: ${item.value}`,
        value: item.value,
        tier: "EXTERNAL",
        weight,
        simulated,
        source: { engine: "playbook", ref, tier: "EXTERNAL" },
      });
    } else if (prefix === "static" && rest.includes(":")) {
      const [sha, finding] = rest.split(":");
      const high = STATIC_HIGH_WEIGHTS[finding];
      add({
        key: `file:${sha}:static:${finding}`,
        family: "attachment",
        class: "SUSPICIOUS",
        label: `Static analysis: ${item.value.slice(0, 140)}`,
        value: finding,
        tier: "LOCAL_ANALYSIS",
        weight: high ?? WEIGHTS["attachment:static_medium"],
        simulated,
        source: { engine: "playbook", ref, tier: "LOCAL_ANALYSIS" },
      });
    } else if (prefix === "content" && rest.startsWith("prompt_injection")) {
      add({
        key: "content:prompt_injection",
        family: "content",
        class: "SUSPICIOUS",
        label: "Instructions aimed at an AI system (prompt injection)",
        value: item.value.slice(0, 200),
        tier: "LOCAL_ANALYSIS",
        weight: WEIGHTS["content:prompt_injection"],
        simulated,
        source: { engine: "playbook", ref, tier: "LOCAL_ANALYSIS" },
      });
    } else if (item.observation === "UNKNOWN") {
      add({
        key: ref,
        family: null,
        class: "UNKNOWN",
        label: `No usable result for ${ref}`,
        value: item.value.slice(0, 200),
        tier: null,
        weight: 0,
        simulated,
        source: { engine: "playbook", ref, tier: null },
      });
    }
    // ip:, host:, sha256:, static:<sha>, sender:, message:, similar: are context observations (not scored).
  }
  for (const key of input.playbook?.unknownEvidence ?? [])
    if (!out.some((item) => item.source.ref === key))
      add({
        key,
        family: null,
        class: "UNKNOWN",
        label: `No usable result for ${key}`,
        value: "UNKNOWN",
        tier: null,
        weight: 0,
        simulated: false,
        source: { engine: "playbook", ref: key, tier: null },
      });
  return out;
}

/** No usable result: never allowed to replace a conclusive finding (risk-1.4.0). */
const inconclusive = (candidate: Candidate) =>
  candidate.class === "UNKNOWN" || candidate.class === "MISSING_CHECK";

/**
 * One item per canonical key: a conclusive result always beats one with no
 * usable result (an UNKNOWN verification never erases a reported FAIL);
 * otherwise the strongest tier wins, then the strongest class. All sources
 * are kept.
 */
function merge(candidates: Candidate[]) {
  const byKey = new Map<string, { best: Candidate; all: Candidate[] }>();
  for (const candidate of candidates) {
    const entry = byKey.get(candidate.key);
    if (!entry) {
      byKey.set(candidate.key, { best: candidate, all: [candidate] });
      continue;
    }
    entry.all.push(candidate);
    const a = candidate;
    const b = entry.best;
    if (inconclusive(a) !== inconclusive(b)) {
      if (inconclusive(b)) entry.best = a;
      continue;
    }
    const aTier = a.tier ? TIER_RANK[a.tier] : 0;
    const bTier = b.tier ? TIER_RANK[b.tier] : 0;
    if (
      aTier > bTier ||
      (aTier === bTier &&
        (a.severityRank > b.severityRank ||
          (a.severityRank === b.severityRank && a.weight > b.weight)))
    )
      entry.best = a;
  }
  return [...byKey.values()].map(({ best, all }) => {
    const sources = all
      .map((item) => item.source)
      .filter(
        (source, index, list) =>
          list.findIndex(
            (other) =>
              other.engine === source.engine && other.ref === source.ref,
          ) === index,
      );
    const evidence: RiskEvidence = {
      key: best.key,
      family: best.family,
      class: best.class,
      label: best.label,
      value: best.value,
      tier: best.tier,
      weight: best.weight,
      simulated: best.simulated,
      sources,
    };
    return { evidence, all };
  });
}

const round = (value: number, digits = 3) =>
  Math.round(value * 10 ** digits) / 10 ** digits;

/* ---------- The assessment ---------- */

export function assessRisk(input: RiskInput): RiskAssessment {
  const stances: Record<EngineName, Stance> = {
    behavioral: behavioralStance(input.behavioral),
    indicator: indicatorStance(input.indicator),
    playbook: playbookStance(input.playbook),
  };
  const merged = merge(collectCandidates(input));
  const evidence = merged.map((item) => item.evidence);

  // Missing checks: engines that did not run, and Playbook security gaps.
  const missingChecks = [
    ...(stances.behavioral === "NOT_RUN"
      ? ["engine:behavioral (no AI analysis report)"]
      : []),
    ...(stances.playbook === "NOT_RUN"
      ? ["engine:playbook (no finished investigation)"]
      : []),
    ...(input.indicator ? [] : ["engine:indicator"]),
    ...(stances.playbook !== "NOT_RUN"
      ? (input.playbook?.securityGaps ?? [])
      : []),
  ];
  for (const check of missingChecks)
    evidence.push({
      key: `missing:${check}`,
      family: null,
      class: "MISSING_CHECK",
      label: `Not performed: ${check}`,
      value: "MISSING",
      tier: null,
      weight: 0,
      simulated: false,
      sources: [],
    });

  // Severity score (not a probability): saturating product within capped
  // families, plus one bounded Behavioral term.
  const families = (Object.keys(FAMILY_CAPS) as Family[]).map((family) => {
    const items = evidence.filter(
      (item) =>
        item.family === family &&
        (item.class === "SUSPICIOUS" || item.class === "CONFIRMED_MALICIOUS"),
    );
    const raw =
      1 - items.reduce((product, item) => product * (1 - item.weight), 1);
    return {
      family,
      combined: round(Math.min(FAMILY_CAPS[family], raw)),
      cap: FAMILY_CAPS[family],
      items: items.length,
    };
  });
  const behavioral = input.behavioral;
  const behavioralTerm =
    behavioral && stances.behavioral !== "BENIGN"
      ? round(
          Math.min(
            BEHAVIORAL_CAP,
            (Math.max(0, Math.min(100, behavioral.aiScore)) / 100) *
              BEHAVIORAL_CONFIDENCE_FACTOR[behavioral.confidence],
          ),
        )
      : 0;
  let score = Math.round(
    100 *
      (1 -
        families.reduce((product, item) => product * (1 - item.combined), 1) *
          (1 - behavioralTerm)),
  );

  const confirmed = evidence.filter(
    (item) => item.class === "CONFIRMED_MALICIOUS",
  );
  const confirmedFamilies = new Set(confirmed.map((item) => item.family));
  if (confirmed.length)
    score = Math.max(
      score,
      confirmedFamilies.size >= 2 ? CONFIRMED_FLOOR_MULTI : CONFIRMED_FLOOR,
    );
  score = Math.max(0, Math.min(100, score));

  const suspicious = evidence.filter((item) => item.class === "SUSPICIOUS");
  const benignSignals = evidence.filter(
    (item) => item.class === "BENIGN_SIGNAL",
  );
  const unknowns = evidence.filter((item) => item.class === "UNKNOWN");

  // Completeness is separate from severity.
  const missingSecurity =
    stances.playbook !== "NOT_RUN"
      ? (input.playbook?.securityGaps.length ?? 0)
      : 0;
  const completenessScore = Math.max(
    0,
    100 -
      (stances.behavioral === "NOT_RUN"
        ? COMPLETENESS_PENALTIES.behavioralMissing
        : 0) -
      (input.indicator ? 0 : COMPLETENESS_PENALTIES.indicatorMissing) -
      (stances.playbook === "NOT_RUN"
        ? COMPLETENESS_PENALTIES.playbookMissing
        : 0) -
      Math.min(
        COMPLETENESS_PENALTIES.missingChecksMax,
        missingSecurity * COMPLETENESS_PENALTIES.perMissingCheck,
      ) -
      Math.min(
        COMPLETENESS_PENALTIES.unknownMax,
        unknowns.length * COMPLETENESS_PENALTIES.perUnknown,
      ),
  );
  const completenessLevel =
    missingChecks.length === 0 && unknowns.length === 0
      ? "COMPLETE"
      : completenessScore >= 50
        ? "PARTIAL"
        : "MINIMAL";

  // Conflicts.
  const conflicts: RiskConflict[] = [];
  const strongRisk =
    confirmed.length > 0 ||
    suspicious.some(
      (item) => item.tier === "VERIFIED" || item.tier === "EXTERNAL",
    );
  const engines = Object.keys(stances) as EngineName[];
  for (const a of engines)
    for (const b of engines) {
      if (a >= b) continue;
      const [risky, calm] =
        RISKY.includes(stances[a]) && ["BENIGN", "SPAM"].includes(stances[b])
          ? [a, b]
          : RISKY.includes(stances[b]) &&
              ["BENIGN", "SPAM"].includes(stances[a])
            ? [b, a]
            : [null, null];
      if (!risky || !calm) continue;
      const description = `${risky} says ${stances[risky]} while ${calm} says ${stances[calm]}.`;
      if (confirmed.length)
        conflicts.push({
          type: "ENGINE_VERDICT",
          between: [risky, calm],
          description,
          resolution: `Resolved by evidence precedence: confirmed malicious evidence (${confirmed.map((item) => item.key).join(", ")}) outweighs the ${stances[calm]} assessment.`,
          resolved: true,
        });
      else if (strongRisk)
        conflicts.push({
          type: "ENGINE_VERDICT",
          between: [risky, calm],
          description,
          resolution:
            "Resolved toward the higher risk: verified or externally sourced suspicious evidence is not cancelled by a benign assessment.",
          resolved: true,
        });
      else
        conflicts.push({
          type: "ENGINE_VERDICT",
          between: [risky, calm],
          description,
          resolution:
            "Unresolved: no confirmed or verified evidence settles it. Human review recommended.",
          resolved: false,
        });
    }
  for (const { evidence: item, all } of merged) {
    if (item.family === "authentication") {
      const reportedFail = all.some(
        (candidate) =>
          candidate.tier !== "VERIFIED" && candidate.value === "FAIL",
      );
      const verified = all.find((candidate) => candidate.tier === "VERIFIED");
      if (reportedFail && verified && verified.value === "PASS")
        conflicts.push({
          type: "AUTHENTICATION",
          between: ["reported", "verified"],
          description: `${item.key}: a header or rule reports FAIL but independent verification passed.`,
          resolution:
            "Resolved by tier precedence: the independent verification is used; the reported failure is not scored.",
          resolved: true,
        });
    }
    if (
      item.key.endsWith(":reputation") &&
      item.family === "url" &&
      item.class === "BENIGN_SIGNAL"
    ) {
      const host = item.key.split(":")[1];
      const local = evidence.filter(
        (other) =>
          other.family === "url" &&
          other.key.startsWith(`url:${host}:`) &&
          other.class === "SUSPICIOUS",
      );
      if (local.length)
        conflicts.push({
          type: "URL_REPUTATION",
          between: ["external reputation", "local inspection"],
          description: `${host}: external reputation is CLEAN but local inspection flagged ${local.map((other) => other.key.split(":").pop()).join(", ")}.`,
          resolution:
            "Resolved toward the higher risk: a clean reputation does not cancel a deceptive link.",
          resolved: true,
        });
    }
  }
  const unresolved = conflicts.filter((conflict) => !conflict.resolved).length;

  // Verdict.
  const anyRiskyStance = engines.some((engine) =>
    RISKY.includes(stances[engine]),
  );
  const anySpam = engines.some((engine) => stances[engine] === "SPAM");
  const verifiedBenign = benignSignals.some(
    (item) => item.tier === "VERIFIED" || item.tier === "EXTERNAL",
  );
  let verdict: RiskAssessment["verdict"];
  if (confirmed.length || score >= THRESHOLDS.malicious) verdict = "MALICIOUS";
  else if (score >= THRESHOLDS.suspicious) verdict = "SUSPICIOUS";
  else if (anySpam && suspicious.length === 0) verdict = "SPAM_BULK";
  else if (
    score < THRESHOLDS.benignMax &&
    suspicious.length === 0 &&
    completenessLevel === "COMPLETE" &&
    verifiedBenign &&
    unresolved === 0 &&
    !anyRiskyStance
  )
    verdict = "BENIGN";
  else verdict = "INCONCLUSIVE";

  const level: RiskAssessment["level"] = confirmed.length
    ? "CRITICAL"
    : score >= THRESHOLDS.malicious
      ? "HIGH"
      : score >= THRESHOLDS.suspicious
        ? "MEDIUM"
        : "LOW";

  // Confidence is separate from severity and completeness.
  const ran = engines.filter((engine) => stances[engine] !== "NOT_RUN");
  const direction =
    verdict === "MALICIOUS" || verdict === "SUSPICIOUS"
      ? "risky"
      : verdict === "BENIGN" || verdict === "SPAM_BULK"
        ? "calm"
        : "uncertain";
  const agrees = (stance: Stance) =>
    direction === "risky"
      ? RISKY.includes(stance)
      : direction === "calm"
        ? ["BENIGN", "SPAM", "NO_FINDINGS"].includes(stance)
        : ["UNCERTAIN", "NO_FINDINGS"].includes(stance);
  const agreeing = ran.filter((engine) => agrees(stances[engine]));
  // Engines are not fully independent: the Behavioral AI is shown the
  // Indicator findings, and the Playbook re-runs the same rules. An agreeing
  // engine earns full credit only when it brings evidence of its own;
  // otherwise it earns half, so shared evidence is not counted as
  // corroboration three times.
  const ownEvidence = (engine: EngineName) =>
    evidence.some(
      (item) =>
        (direction === "risky"
          ? item.class === "CONFIRMED_MALICIOUS" || item.class === "SUSPICIOUS"
          : direction === "calm"
            ? item.class === "BENIGN_SIGNAL" || item.class === "NEUTRAL"
            : item.class !== "MISSING_CHECK") &&
        item.sources.some((source) => source.engine === engine) &&
        !item.sources.some((source) => source.engine === "indicator"),
    );
  const credit = (engine: EngineName) => {
    if (engine === "indicator") return 1;
    const sharesWithIndicator = agreeing.includes("indicator");
    if (!sharesWithIndicator) return 1;
    if (engine === "behavioral") return SHARED_EVIDENCE_CREDIT;
    return ownEvidence(engine) ? 1 : SHARED_EVIDENCE_CREDIT;
  };
  const sharedEngines = agreeing.filter((engine) => credit(engine) < 1);
  // Agreement is measured over all three engines: one that did not run
  // cannot corroborate anything, so it lowers confidence.
  const agreement =
    agreeing.reduce((sum, engine) => sum + credit(engine), 0) / engines.length;
  const factors = [
    `base 0.40`,
    `+${round(0.3 * agreement, 2)} engine agreement (${agreeing.length} of 3 engines agree: ${agreeing.join(", ") || "none"}; ${ran.length} ran${sharedEngines.length ? `; half credit for ${sharedEngines.join(", ")} because it relies on evidence shared with the Indicator engine` : ""})`,
    `+${round((0.3 * completenessScore) / 100, 2)} completeness ${completenessScore}/100`,
    ...(confirmed.length ? ["+0.15 confirmed malicious evidence"] : []),
    ...(unresolved
      ? [`-${round(0.15 * unresolved, 2)} unresolved conflicts (${unresolved})`]
      : []),
    ...(direction === "uncertain"
      ? ["capped at 0.60 for an inconclusive verdict"]
      : []),
    ...(completenessLevel === "MINIMAL"
      ? ["capped at 0.45 because completeness is MINIMAL"]
      : []),
    `never above ${CONFIDENCE_MAX}: this is a heuristic evidence-strength rating, not a probability of being correct`,
  ];
  let confidenceScore =
    0.4 +
    0.3 * agreement +
    (0.3 * completenessScore) / 100 +
    (confirmed.length ? 0.15 : 0) -
    0.15 * unresolved;
  if (direction === "uncertain")
    confidenceScore = Math.min(0.6, confidenceScore);
  // An assessment built on minimal coverage cannot claim more than LOW confidence.
  if (completenessLevel === "MINIMAL")
    confidenceScore = Math.min(0.45, confidenceScore);
  confidenceScore = round(
    Math.max(0, Math.min(CONFIDENCE_MAX, confidenceScore)),
    2,
  );
  const confidenceLevel =
    confidenceScore >= 0.75
      ? "HIGH"
      : confidenceScore >= 0.5
        ? "MEDIUM"
        : "LOW";

  // Explanation, strongest evidence first.
  const top = [
    ...confirmed,
    ...suspicious.sort((a, b) => b.weight - a.weight),
  ].slice(0, 6);
  const explanation = [
    `Verdict ${verdict} with risk severity ${score}/100 (${level}); evidence-strength confidence ${confidenceLevel} (${confidenceScore}, heuristic, not a probability); completeness ${completenessLevel} (${completenessScore}/100).`,
    ...(confirmed.length
      ? [
          `Confirmed malicious evidence sets a floor of ${confirmedFamilies.size >= 2 ? CONFIRMED_FLOOR_MULTI : CONFIRMED_FLOOR}: ${confirmed.map((item) => item.label).join("; ")}.`,
        ]
      : []),
    ...top
      .filter((item) => item.class === "SUSPICIOUS")
      .map(
        (item) =>
          `Suspicious: ${item.label} (weight ${item.weight}, reported by ${[...new Set(item.sources.map((source) => source.engine))].join(" + ")}${item.simulated ? ", simulated" : ""}).`,
      ),
    ...(behavioralTerm
      ? [
          `Behavioral AI term ${behavioralTerm} (${behavioral!.classification}, AI score ${behavioral!.aiScore}, ${behavioral!.confidence} confidence).`,
        ]
      : []),
    ...families
      .filter((item) => item.items > 1 && item.combined >= item.cap)
      .map(
        (item) =>
          `The ${item.family} family is capped at ${item.cap}: ${item.items} correlated signals did not inflate the score.`,
      ),
    ...(missingChecks.length
      ? [`Not performed (never treated as safe): ${missingChecks.join("; ")}.`]
      : []),
    ...(unknowns.length
      ? [
          `No usable result (unverified): ${unknowns.map((item) => item.key).join(", ")}.`,
        ]
      : []),
    ...conflicts.map(
      (conflict) => `Conflict: ${conflict.description} ${conflict.resolution}`,
    ),
    ...(verdict === "INCONCLUSIVE"
      ? ["No threat was established, but safety was not established either."]
      : []),
    ...(input.behavioral?.userMarkedNotThreat
      ? [
          "The user marked this email as not a threat; that correction is recorded but does not change the risk score.",
        ]
      : []),
  ];

  return {
    version: RISK_ENGINE_VERSION,
    score,
    level,
    verdict,
    scoreMeaning: SCORE_MEANING,
    coverage:
      input.coverage ??
      (input.behavioral || playbookStance(input.playbook) !== "NOT_RUN"
        ? "CONTENT_ANALYZED"
        : "METADATA_ONLY"),
    confidence: {
      score: confidenceScore,
      level: confidenceLevel,
      kind: "HEURISTIC_EVIDENCE_STRENGTH",
      meaning: CONFIDENCE_MEANING,
      factors,
    },
    completeness: {
      score: completenessScore,
      level: completenessLevel,
      missingChecks,
      unknownResults: unknowns.map((item) => item.key),
    },
    engines: {
      behavioral: {
        stance: stances.behavioral,
        detail: behavioral
          ? {
              classification: behavioral.classification,
              aiScore: behavioral.aiScore,
              confidence: behavioral.confidence,
              reportVersion: behavioral.reportVersion ?? null,
              evidence: behavioral.evidence.slice(0, 20),
              humanReviewRecommended: behavioral.humanReviewRecommended,
            }
          : {},
      },
      indicator: {
        stance: stances.indicator,
        detail: input.indicator
          ? {
              origin: input.indicator.origin,
              findings: input.indicator.findings.map(
                (item) => `${item.checkId} (${item.severity})`,
              ),
            }
          : {},
      },
      playbook: {
        stance: stances.playbook,
        detail: input.playbook
          ? {
              runId: input.playbook.runId,
              status: input.playbook.status,
              ...(input.playbook.verdictPublished
                ? { verdictPublished: true }
                : {}),
              verdict: input.playbook.verdict,
              confidence: input.playbook.confidence,
              securityGaps: input.playbook.securityGaps,
              documentationGaps: input.playbook.documentationGaps,
            }
          : {},
      },
    },
    evidence: evidence.sort(
      (a, b) =>
        CLASS_RANK[b.class] - CLASS_RANK[a.class] ||
        b.weight - a.weight ||
        a.key.localeCompare(b.key),
    ),
    families,
    behavioralTerm,
    conflicts,
    humanReviewRecommended:
      unresolved > 0 ||
      verdict === "INCONCLUSIVE" ||
      Boolean(
        input.behavioral?.humanReviewRecommended && verdict !== "MALICIOUS",
      ),
    userCorrection: Boolean(input.behavioral?.userMarkedNotThreat),
    explanation,
  };
}
