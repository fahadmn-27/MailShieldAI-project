/*
 * Basic Analysis (basic-1.1.0): automatic, deterministic, metadata-only.
 *
 * Input is limited to sender, Reply-To, Return-Path, recipients, subject,
 * dates, selected headers, and the results of permitted sender IP and
 * domain lookups. It never sees bodies, snippets, links, or attachments, and
 * it makes no AI calls. Its result is preliminary: it can raise suspicion
 * but never establishes that an email is safe.
 *
 * Scoring reuses the Risk Engine (same weights, families, and caps), so a
 * metadata signal counts the same in Basic Analysis and in a Deep Check.
 */
import { runDeterministicChecks } from "../analysis/deterministic";
import { assessRisk, type PlaybookInput } from "../risk/engine";
import { THRESHOLDS } from "../risk/rules";
import type { CapturedHeaders } from "../headers-core";
import {
  addressDomain,
  parseReceivedChain,
  receiverAuthResults,
} from "../playbook/header-core";

export const BASIC_VERSION = "basic-1.1.0";

export type BasicClassification =
  "HIGH_RISK" | "SUSPICIOUS" | "LOW_RISK" | "INCONCLUSIVE";

export type LookupOutcome = {
  /** What was looked up, by kind only (never the value in this field). */
  kind: "SENDER_IP" | "SENDER_DOMAIN" | "REPLY_TO_DOMAIN" | "SPF";
  status: "OK" | "NOT_PERFORMED" | "UNKNOWN";
  /** Reason when not performed: CONSENT_REQUIRED, NOT_CONFIGURED, ... */
  reason?: string;
  /** Verdict when OK (MALICIOUS, SUSPICIOUS, CLEAN, LOW_RISK, PASS, FAIL, ...). */
  verdict?: string;
  source?: string;
};

export type BasicInput = {
  sender: string | null;
  replyTo: string | null;
  subject: string | null;
  selectedHeaders: Record<string, string | null>;
  rawHeaders: CapturedHeaders | null;
  lookups: {
    senderIp: string | null;
    results: (LookupOutcome & { target: string | null })[];
  };
};

export type BasicResult = {
  version: string;
  tier: "BASIC_METADATA";
  preliminary: true;
  score: number;
  scoreMeaning: string;
  level: "LOW" | "MEDIUM" | "HIGH";
  classification: BasicClassification;
  findings: {
    key: string;
    label: string;
    value: string;
    class: string;
    tier: string | null;
  }[];
  lookups: LookupOutcome[];
  /**
   * Reported results come from the receiving server's Authentication-Results
   * header. Only SPF can be re-verified from metadata; DKIM needs the body and
   * DMARC depends on DKIM, so neither is independently verified here.
   */
  authentication: {
    reportedBy: string | null;
    spf: { reported: string; verified: string };
    dkim: { reported: string; verified: "NOT_VERIFIED"; note: string };
    dmarc: { reported: string; verified: "NOT_VERIFIED"; note: string };
  };
  checked: string[];
  notChecked: string[];
  explanation: string[];
};

const NOT_CHECKED = [
  "Email body text (not fetched)",
  "Links in the body (not fetched)",
  "Attachments (not fetched, opened, or scanned)",
  "DKIM signature re-verification (needs the body; only the reported result is used)",
  "DMARC re-verification (depends on DKIM; only the reported result is used)",
];

/** The IP that connected to the receiving server: the newest hop with a public IP. */
export function connectingIp(rawHeaders: CapturedHeaders | null) {
  const hops = parseReceivedChain(rawHeaders);
  for (const hop of hops) if (hop.publicIps.length) return hop.publicIps[0];
  return null;
}

export function senderDomains(input: {
  sender: string | null;
  replyTo: string | null;
}) {
  return {
    sender: addressDomain(input.sender),
    replyTo: addressDomain(input.replyTo),
  };
}

export function analyzeMetadata(input: BasicInput): BasicResult {
  // Deterministic checks with every content field empty.
  const deterministic = runDeterministicChecks({
    sender: input.sender,
    replyTo: input.replyTo,
    subject: input.subject,
    body: "",
    links: [],
    attachments: [],
    headers: input.selectedHeaders,
    // Metadata only: recipients and thread headers (no body).
    rawHeaders: input.rawHeaders,
  });

  const evidence: PlaybookInput["evidence"] = [];
  const add = (
    dedupKey: string,
    value: string,
    observation: string,
    source: string,
  ) =>
    evidence.push({
      dedupKey,
      kind: dedupKey.split(":")[0],
      value,
      observation,
      source,
      simulated: false,
    });

  // Header observations.
  const domains = senderDomains(input);
  const returnPath = addressDomain(input.selectedHeaders.returnPath);
  if (domains.sender && returnPath && returnPath !== domains.sender)
    add(
      "header:return_path_domain_mismatch",
      `Return-Path ${returnPath} differs from From ${domains.sender}`,
      "SUSPICIOUS",
      "local.header_parser",
    );
  const hops = parseReceivedChain(input.rawHeaders);
  if (input.rawHeaders && hops.length === 0)
    add(
      "header:no_received_chain",
      "No Received headers",
      "SUSPICIOUS",
      "local.header_parser",
    );

  // Authentication results reported by the receiving server (Google).
  const reported = receiverAuthResults(
    input.selectedHeaders.authenticationResults,
  );
  const fromGoogle = /^\s*mx\.google\.com\b/i.test(
    input.selectedHeaders.authenticationResults ?? "",
  );
  for (const method of ["spf", "dkim", "dmarc"] as const)
    if (reported[method].result !== "UNKNOWN")
      add(
        `auth:${method}`,
        reported[method].result,
        reported[method].result === "FAIL" ? "SUSPICIOUS" : "OBSERVED",
        fromGoogle ? "gmail.authentication_results" : "local.header_parser",
      );

  // Permitted lookups.
  for (const lookup of input.lookups.results) {
    if (lookup.status !== "OK" || !lookup.verdict || !lookup.target) continue;
    const observation =
      lookup.verdict === "MALICIOUS" || lookup.verdict === "SUSPICIOUS"
        ? lookup.verdict
        : lookup.verdict === "CLEAN"
          ? "CLEAN"
          : "OBSERVED";
    if (lookup.kind === "SENDER_IP")
      add(
        `iprep:${lookup.target}`,
        lookup.verdict,
        observation,
        lookup.source ?? "",
      );
    else if (lookup.kind === "SPF")
      add(
        "authverify:spf",
        lookup.verdict,
        lookup.verdict === "FAIL" ? "SUSPICIOUS" : "OBSERVED",
        "dns",
      );
    else
      add(
        `domainrep:${lookup.target}`,
        lookup.verdict,
        observation,
        lookup.source ?? "",
      );
  }
  const unknownEvidence = input.lookups.results
    .filter((lookup) => lookup.status === "UNKNOWN" && lookup.target)
    .map((lookup) =>
      lookup.kind === "SENDER_IP"
        ? `iprep:${lookup.target}`
        : lookup.kind === "SPF"
          ? "authverify:spf"
          : `domainrep:${lookup.target}`,
    );

  // The Risk Engine scores the metadata evidence. Only its severity score and
  // evidence are used: Basic Analysis has its own preliminary classification.
  const risk = assessRisk({
    coverage: "METADATA_ONLY",
    behavioral: null,
    indicator: {
      origin: "RECOMPUTED",
      findings: deterministic.findings.map((item) => ({
        checkId: item.checkId,
        severity: item.severity,
        supportingValue: item.supportingValue,
      })),
    },
    playbook: {
      runId: "basic",
      status: "COMPLETED",
      verdict: null,
      confidence: null,
      evidence,
      securityGaps: [],
      unknownEvidence,
      documentationGaps: [],
    },
    attachments: [],
  });

  const findings = risk.evidence
    .filter((item) => item.class !== "MISSING_CHECK")
    .map((item) => ({
      key: item.key,
      label: item.label,
      value: item.value,
      class: item.class,
      tier: item.tier,
    }));
  const anyAuthSignal =
    findings.some((item) => item.key.startsWith("auth:")) ||
    hops.length > 0 ||
    input.lookups.results.some((lookup) => lookup.status === "OK");
  const score = risk.score;
  const classification: BasicClassification =
    score >= THRESHOLDS.malicious
      ? "HIGH_RISK"
      : score >= THRESHOLDS.suspicious
        ? "SUSPICIOUS"
        : anyAuthSignal
          ? "LOW_RISK"
          : "INCONCLUSIVE";
  const level =
    score >= THRESHOLDS.malicious
      ? "HIGH"
      : score >= THRESHOLDS.suspicious
        ? "MEDIUM"
        : "LOW";
  const lookups = input.lookups.results.map((lookup) => ({
    kind: lookup.kind,
    status: lookup.status,
    reason: lookup.reason,
    verdict: lookup.verdict,
    source: lookup.source,
  }));
  const performed = lookups.filter((lookup) => lookup.status === "OK");
  const notPerformed = lookups.filter((lookup) => lookup.status !== "OK");
  const scored = findings.filter(
    (item) =>
      item.class === "SUSPICIOUS" || item.class === "CONFIRMED_MALICIOUS",
  );

  const spfLookup = input.lookups.results.find((item) => item.kind === "SPF");
  const authentication: BasicResult["authentication"] = {
    reportedBy: fromGoogle
      ? "mx.google.com"
      : input.selectedHeaders.authenticationResults
        ? "unverified header"
        : null,
    spf: {
      reported: reported.spf.result,
      verified:
        spfLookup?.status === "OK"
          ? (spfLookup.verdict ?? "UNKNOWN")
          : spfLookup?.status === "UNKNOWN"
            ? "UNKNOWN"
            : "NOT_PERFORMED",
    },
    dkim: {
      reported: reported.dkim.result,
      verified: "NOT_VERIFIED",
      note: "DKIM signatures cover the message body, which Basic Analysis never reads. Run a Deep Check for independent DKIM verification.",
    },
    dmarc: {
      reported: reported.dmarc.result,
      verified: "NOT_VERIFIED",
      note: "DMARC depends on DKIM, so it is not independently verified from metadata.",
    },
  };

  return {
    version: BASIC_VERSION,
    tier: "BASIC_METADATA",
    preliminary: true,
    score,
    scoreMeaning:
      "Preliminary risk severity (0-100) from metadata only; not a probability and never a confirmation of safety.",
    level,
    classification,
    findings,
    lookups,
    authentication,
    checked: [
      "Sender, Reply-To, and Return-Path consistency",
      "Subject wording",
      "Received chain",
      `Authentication results as reported by ${authentication.reportedBy ?? "no receiving server"} (not independently verified)`,
      ...performed.map(
        (lookup) => `${lookupName(lookup.kind)} (${lookup.source ?? "lookup"})`,
      ),
    ],
    notChecked: [
      ...NOT_CHECKED,
      ...notPerformed.map(
        (lookup) =>
          `${lookupName(lookup.kind)}: ${lookup.status === "UNKNOWN" ? "no usable result" : `not performed (${lookup.reason ?? "unavailable"})`}`,
      ),
    ],
    explanation: [
      `Preliminary ${classification.replace("_", " ").toLowerCase()} from metadata only (severity ${score}/100).`,
      ...scored.slice(0, 6).map((item) => `Warning sign: ${item.label}.`),
      ...(classification === "LOW_RISK"
        ? [
            "No metadata warning signs were found. The body, links, and attachments were not checked, so this is not a confirmation that the email is safe.",
          ]
        : []),
      ...(classification === "INCONCLUSIVE"
        ? [
            "Too little metadata was available to assess this email. Run a Deep Check for a full investigation.",
          ]
        : []),
    ],
  };
}

function lookupName(kind: LookupOutcome["kind"]) {
  return kind === "SENDER_IP"
    ? "Sender IP reputation"
    : kind === "SENDER_DOMAIN"
      ? "Sender domain reputation"
      : kind === "REPLY_TO_DOMAIN"
        ? "Reply-To domain reputation"
        : "SPF re-verification";
}
