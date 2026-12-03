import { runDeterministicChecks } from "../analysis/deterministic";
import type { AnalysisEmail, NormalizedLink } from "../analysis/types";
import type { CapturedHeaders } from "../headers-core";
import { headerValues } from "../headers-core";
import type { PlaybookDefinition } from "./definition";
import { integrationConfig } from "./integrations/config";
import {
  authResolver,
  checkEmailAuthentication,
  type AuthCheck,
  type DnsResolver,
} from "./integrations/email-auth";
import { staticScan } from "./integrations/static-scan";
import { hashAttachment } from "../attachment-hash";
import { AUTH_MEANING } from "./agent/toolbox";
import {
  addressDomain,
  defangUrl,
  originIp,
  parseReceivedChain,
  receiverAuthResults,
  urlHost,
} from "./header-core";
import type {
  ActionResult,
  CoverageGap,
  EvidenceItem,
  StageExecutionResult,
} from "./state";

/*
 * Stage executors. They read the investigation context and return action
 * results, evidence, and outputs. They never write to the database, send
 * email content anywhere, visit URLs, or execute attachments; the
 * orchestrator alone persists results. Actions that need an external tool
 * or the AI agent report NOT_PERFORMED with a reason until those phases are
 * enabled, which the run records as a coverage gap (never as clean).
 */

export type ContextAttachment = {
  fileName: string;
  mimeType: string;
  sizeBytes: number;
  sha256: string | null;
  md5: string | null;
  gmailAttachmentId: string | null;
};

export type RawLoad =
  | {
      available: true;
      source: string;
      sha256: string;
      headers: CapturedHeaders | null;
      /** Original bytes, server-side only; never shown to the model. */
      bytes?: Buffer;
    }
  | { available: false; reason: string };

export type PriorStage = {
  stageId: string;
  status: string;
  output: unknown;
  gaps: CoverageGap[];
  actions?: ActionResult[];
  evidence: {
    kind: string;
    dedupKey: string;
    value: string;
    observation: string;
    source?: string;
    simulated?: boolean;
  }[];
};

export type SimilarMessage = {
  id: string;
  subject: string | null;
  matchedOn: string[];
};

export type InvestigationContext = {
  playbook: PlaybookDefinition;
  email: {
    id: string;
    source: "GMAIL" | "EML_UPLOAD" | "GMAIL_ADDON";
    sender: string | null;
    replyTo: string | null;
    recipients: unknown;
    subject: string | null;
    receivedAt: Date | null;
    plainTextBody: string;
    links: NormalizedLink[];
    attachments: ContextAttachment[];
    selectedHeaders: Record<string, string | null>;
    rawHeaders: CapturedHeaders | null;
  };
  /** Loads the original message server-side (memoized per invocation). */
  loadRaw: () => Promise<RawLoad>;
  /**
   * Throws if the run's Deep Check authorization has expired or been revoked.
   * The agent calls it before every model call (Phase 6.1).
   */
  assertActive?: () => Promise<void>;
  priorStages: PriorStage[];
  /**
   * Loads one attachment's bytes server-side for hashing and static analysis
   * (index into email.attachments). Never shown to the model.
   */
  loadAttachment?: (index: number) => Promise<Buffer | null>;
  /** Live audit events from inside a stage (agent reasoning, tool calls); optional. */
  recordEvent?: (
    type: string,
    actor: "AGENT" | "TOOL" | "SYSTEM",
    detail: Record<string, unknown>,
  ) => void;
  /** DNS resolver for independent authentication (tests inject one). */
  dnsResolver?: DnsResolver;
  findSimilarMessages: (keys: {
    senderDomain: string | null;
    urlHosts: string[];
    sha256: string[];
  }) => Promise<SimilarMessage[]>;
};

export type StageExecutor = (
  context: InvestigationContext,
) => Promise<StageExecutionResult>;

const performed = (
  actionId: string,
  summary: string,
  tools: string[],
  data?: unknown,
): ActionResult => ({
  actionId,
  outcome: "PERFORMED",
  summary,
  tools,
  data,
});
const notPerformed = (
  actionId: string,
  reason: ActionResult["reason"],
  summary: string,
  tools: string[],
): ActionResult => ({
  actionId,
  outcome: "NOT_PERFORMED",
  reason,
  summary,
  tools,
});
const notApplicable = (actionId: string, summary: string): ActionResult => ({
  actionId,
  outcome: "NOT_APPLICABLE",
  summary,
});

function analysisEmail(context: InvestigationContext): AnalysisEmail {
  return {
    sender: context.email.sender,
    replyTo: context.email.replyTo,
    subject: context.email.subject,
    body: context.email.plainTextBody,
    links: context.email.links,
    attachments: context.email.attachments.map(
      ({ fileName, mimeType, sizeBytes }) => ({
        fileName,
        mimeType,
        sizeBytes,
      }),
    ),
    headers: context.email.selectedHeaders,
    rawHeaders: context.email.rawHeaders,
  };
}

function prior(context: InvestigationContext, stageId: string) {
  const stage = context.priorStages.find((item) => item.stageId === stageId);
  return (stage?.output ?? {}) as Record<string, unknown>;
}

/** Headers come from capture at import, or are re-derived from the original message for older emails. */
async function effectiveHeaders(context: InvestigationContext) {
  if (context.email.rawHeaders)
    return { headers: context.email.rawHeaders, source: "IMPORT_CAPTURE" };
  const raw = await context.loadRaw();
  if (raw.available && raw.headers)
    return { headers: raw.headers, source: "ORIGINAL_MESSAGE" };
  return { headers: null, source: "UNAVAILABLE" };
}

const reportIntake: StageExecutor = async (context) => {
  const email = context.email;
  const messageId = email.selectedHeaders.messageId ?? null;
  const metadata = {
    source: email.source,
    sender: email.sender,
    replyTo: email.replyTo,
    recipients: email.recipients,
    subject: email.subject,
    messageId,
    receivedAt: email.receivedAt?.toISOString() ?? null,
    linkCount: email.links.length,
    attachmentCount: email.attachments.length,
    missingFields: [
      !email.sender && "sender",
      !email.subject && "subject",
      !messageId && "messageId",
      !email.receivedAt && "receivedAt",
    ].filter(Boolean),
  };
  const raw = await context.loadRaw();
  const headers = await effectiveHeaders(context);
  const actions: ActionResult[] = [
    performed(
      "load_metadata",
      "Metadata recorded; missing fields are listed.",
      ["local.email_metadata"],
    ),
    raw.available
      ? performed(
          "preserve_original",
          `Original message loaded (${raw.source}); SHA-256 recorded.`,
          ["local.raw_message"],
        )
      : notPerformed(
          "preserve_original",
          "INPUT_UNAVAILABLE",
          `Original message unavailable (${raw.reason}). Independent header verification will not be possible.`,
          ["local.raw_message"],
        ),
    performed(
      "record_user_interaction",
      "User interaction is UNKNOWN: MailShield cannot observe clicks or file opens.",
      ["local.user_context"],
      { clickedLink: "UNKNOWN", openedAttachment: "UNKNOWN" },
    ),
  ];
  const evidence: EvidenceItem[] = [];
  if (raw.available)
    evidence.push({
      actionId: "preserve_original",
      kind: "message_hash",
      dedupKey: `message:${raw.sha256}`,
      value: raw.sha256,
      observation: "OBSERVED",
      source: "local.raw_message",
    });
  return {
    actions,
    evidence,
    output: {
      metadata,
      rawSha256: raw.available ? raw.sha256 : null,
      rawUnavailableReason: raw.available ? null : raw.reason,
      headerSource: headers.source,
      userInteraction: { clickedLink: "UNKNOWN", openedAttachment: "UNKNOWN" },
    },
  };
};

const initialTriage: StageExecutor = async (context) => {
  const findings = runDeterministicChecks(analysisEmail(context)).findings;
  const identity = findings.filter((item) =>
    item.checkId.startsWith("sender."),
  );
  const pressure = findings.filter((item) =>
    item.checkId.startsWith("content."),
  );
  const evidence: EvidenceItem[] = [...identity, ...pressure].map((item) => ({
    actionId: item.checkId.startsWith("sender.")
      ? "sender_identity_check"
      : "content_pressure_check",
    kind: "triage_flag",
    dedupKey: `rule:${item.checkId}`,
    value: item.supportingValue,
    observation: item.severity === "LOW" ? "OBSERVED" : "SUSPICIOUS",
    source: "local.indicator_engine",
    detail: {
      checkId: item.checkId,
      severity: item.severity,
      explanation: item.explanation,
    },
  }));
  return {
    actions: [
      performed(
        "sender_identity_check",
        `${identity.length} sender identity flag(s).`,
        ["local.indicator_engine"],
      ),
      performed(
        "content_pressure_check",
        `${pressure.length} urgency, credential, or payment flag(s).`,
        ["local.indicator_engine"],
      ),
      performed(
        "user_context_check",
        "No user context was provided; recorded as UNKNOWN.",
        ["local.user_context"],
        { expectedRequest: "UNKNOWN" },
      ),
    ],
    evidence,
    output: {
      triageFlags: [...identity, ...pressure].map((item) => item.checkId),
      // Triage never closes an investigation; both branches continue to header analysis.
      initialAssessment:
        identity.length || pressure.length
          ? "NEEDS_ANALYSIS"
          : "BENIGN_CANDIDATE_VERIFY",
    },
  };
};

/**
 * Retrospective SPF/DKIM/DMARC check of the stored original against current
 * DNS, through the shared, guarded check (checkEmailAuthentication: trusted
 * SMTP context, timeouts with cancellation, query cap, absence vs failure,
 * no local part in DNS). Only DNS queries leave MailShield.
 */
async function verifyAuthenticationLocally(
  context: InvestigationContext,
): Promise<
  | { ok: true; check: Extract<AuthCheck, { data: unknown }> }
  | {
      ok: false;
      reason: "INPUT_UNAVAILABLE" | "SERVICE_UNAVAILABLE";
      summary: string;
    }
> {
  const raw = await context.loadRaw();
  if (!raw.available || !raw.bytes)
    return {
      ok: false,
      reason: "INPUT_UNAVAILABLE",
      summary: `The original message is unavailable${raw.available ? "" : ` (${raw.reason})`}; SPF, DKIM and DMARC cannot be re-checked and are UNKNOWN.`,
    };
  try {
    const check = await checkEmailAuthentication(
      raw.bytes,
      context.dnsResolver
        ? { resolve: context.dnsResolver }
        : authResolver(integrationConfig().emailAuth),
    );
    if (check.status === "UNAVAILABLE")
      return {
        ok: false,
        reason: "SERVICE_UNAVAILABLE",
        summary: `The DNS re-check could not run (${check.reason}); SPF, DKIM and DMARC are UNKNOWN.`,
      };
    return { ok: true, check };
  } catch {
    return {
      ok: false,
      reason: "SERVICE_UNAVAILABLE",
      summary:
        "The DNS re-check could not complete (DNS_ERROR); SPF, DKIM and DMARC are UNKNOWN.",
    };
  }
}

const headerAnalysis: StageExecutor = async (context) => {
  const { headers, source } = await effectiveHeaders(context);
  const actions: ActionResult[] = [];
  const evidence: EvidenceItem[] = [];
  if (!headers) {
    const summary =
      "Full headers were not captured and the original message is unavailable.";
    return {
      actions: [
        notPerformed("extract_headers", "INPUT_UNAVAILABLE", summary, [
          "local.header_parser",
        ]),
        notPerformed("review_received_chain", "INPUT_UNAVAILABLE", summary, [
          "local.header_parser",
        ]),
        notPerformed(
          "review_receiver_auth_results",
          "INPUT_UNAVAILABLE",
          summary,
          ["local.header_parser"],
        ),
        notPerformed("verify_authentication", "INPUT_UNAVAILABLE", summary, [
          "dns.email_authentication",
        ]),
        notPerformed("ip_reputation", "INPUT_UNAVAILABLE", summary, [
          "ipinfo.lookup",
          "abuseipdb.check",
        ]),
      ],
      evidence,
      output: {
        headerSource: source,
        spf: "UNKNOWN",
        dkim: "UNKNOWN",
        dmarc: "UNKNOWN",
      },
    };
  }
  const hops = parseReceivedChain(headers);
  const origin = originIp(hops);
  const publicIps = [...new Set(hops.flatMap((hop) => hop.publicIps))];
  const auth = receiverAuthResults(
    headerValues(headers, "authentication-results").join("; "),
  );
  const fromDomain = addressDomain(context.email.sender);
  const returnPathDomain = addressDomain(
    headerValues(headers, "return-path")[0],
  );
  const replyToDomain = addressDomain(context.email.replyTo);
  const anomalies: { key: string; text: string }[] = [];
  if (fromDomain && returnPathDomain && fromDomain !== returnPathDomain)
    anomalies.push({
      key: "header:return_path_domain_mismatch",
      text: `Return-Path domain ${returnPathDomain} differs from From domain ${fromDomain}.`,
    });
  if (fromDomain && replyToDomain && fromDomain !== replyToDomain)
    anomalies.push({
      key: "header:reply_to_domain_mismatch",
      text: `Reply-To domain ${replyToDomain} differs from From domain ${fromDomain}.`,
    });
  if (!hops.length)
    anomalies.push({
      key: "header:no_received_chain",
      text: "No Received headers were present.",
    });

  const verified = await verifyAuthenticationLocally(context);
  actions.push(
    performed(
      "extract_headers",
      `${headers.headers.length} header(s) from ${source}${headers.truncated ? " (truncated)" : ""}.`,
      ["local.header_parser"],
    ),
    performed(
      "review_received_chain",
      `${hops.length} Received hop(s); ${publicIps.length} public IP(s).`,
      ["local.header_parser"],
    ),
    performed(
      "review_receiver_auth_results",
      `Receiving server reported at delivery: SPF ${auth.spf.result}, DKIM ${auth.dkim.result}, DMARC ${auth.dmarc.result} (unverified header values).`,
      ["local.header_parser"],
    ),
    !verified.ok
      ? notPerformed(
          "verify_authentication",
          verified.reason,
          verified.summary,
          ["dns.email_authentication"],
        )
      : verified.check.status === "COMPLETE"
        ? performed(
            "verify_authentication",
            `Re-checked now against current DNS (not the receiving server's check at delivery): SPF ${verified.check.data.spf}, DKIM ${verified.check.data.dkim}, DMARC ${verified.check.data.dmarc}.`,
            ["dns.email_authentication"],
          )
        : // Incomplete: never counted as a completed check.
          notPerformed(
            "verify_authentication",
            // A DNS problem (including the seal's key lookup) is a service gap;
            // no trusted SMTP context is an input gap.
            Object.values(verified.check.unknown).some(
              (why) => why?.startsWith("DNS_") || why === "ARC_DNS_FAILURE",
            )
              ? "SERVICE_UNAVAILABLE"
              : "INPUT_UNAVAILABLE",
            `Incomplete DNS re-check: SPF ${verified.check.data.spf}, DKIM ${verified.check.data.dkim}, DMARC ${verified.check.data.dmarc}; not determined: ${Object.entries(
              verified.check.unknown,
            )
              .map(([method, why]) => `${method.toUpperCase()} (${why})`)
              .join(", ")}.`,
            ["dns.email_authentication"],
          ),
    publicIps.length
      ? notPerformed(
          "ip_reputation",
          "NOT_CONFIGURED",
          `Not performed: no IP reputation service is used in this investigation; ${publicIps.length} IP(s) are UNKNOWN.`,
          ["ipinfo.lookup", "abuseipdb.check"],
        )
      : notApplicable(
          "ip_reputation",
          "No public IP addresses were found in the Received chain.",
        ),
  );
  // Independently VERIFIED results, kept apart from the receiver's OBSERVED
  // (unverified) Authentication-Results above.
  if (verified.ok)
    for (const method of ["spf", "dkim", "dmarc"] as const) {
      const result = verified.check.data[method];
      evidence.push({
        actionId: "verify_authentication",
        kind: "verified_auth_result",
        dedupKey: `authverify:${method}`,
        // NONE is a confirmed absence, never a successful authentication.
        value: result === "NONE" ? "VERIFIED_ABSENCE" : result,
        observation:
          result === "FAIL"
            ? "SUSPICIOUS"
            : result === "PASS"
              ? "CLEAN"
              : result === "NONE"
                ? "OBSERVED"
                : "UNKNOWN",
        source: "dns",
        detail: {
          verified: true,
          timing: "RETROSPECTIVE",
          meaning: AUTH_MEANING[method][result],
          notDetermined: verified.check.unknown[method] ?? null,
          details: verified.check.data.details ?? null,
        },
      });
    }
  for (const method of ["spf", "dkim", "dmarc"] as const)
    evidence.push({
      actionId: "review_receiver_auth_results",
      kind: "receiver_auth_result",
      dedupKey: `auth:${method}`,
      value: auth[method].result,
      observation: auth[method].result === "FAIL" ? "SUSPICIOUS" : "OBSERVED",
      source: "local.header_parser",
      detail: {
        reported: auth[method].raw,
        verified: false,
        timing: "AT_DELIVERY",
      },
    });
  for (const ip of publicIps)
    evidence.push({
      actionId: "review_received_chain",
      kind: "ip",
      dedupKey: `ip:${ip}`,
      value: ip,
      observation: "OBSERVED",
      source: "local.header_parser",
      detail: { origin: origin?.ip === ip },
    });
  for (const anomaly of anomalies)
    evidence.push({
      actionId: "review_received_chain",
      kind: "header_anomaly",
      dedupKey: anomaly.key,
      value: anomaly.text,
      observation: "SUSPICIOUS",
      source: "local.header_parser",
    });
  return {
    actions,
    evidence,
    facts: { no_public_ips: publicIps.length === 0 },
    output: {
      headerSource: source,
      receivedHops: hops.slice(0, 30),
      originIp: origin,
      publicIps,
      // Verified values stay UNKNOWN until independent verification runs.
      spf: "UNKNOWN",
      dkim: "UNKNOWN",
      dmarc: "UNKNOWN",
      receiverReported: {
        spf: auth.spf.result,
        dkim: auth.dkim.result,
        dmarc: auth.dmarc.result,
      },
      domains: {
        from: fromDomain,
        returnPath: returnPathDomain,
        replyTo: replyToDomain,
      },
      headerAnomalies: anomalies.map((item) => item.text),
    },
  };
};

const urlAnalysis: StageExecutor = async (context) => {
  const links = context.email.links;
  const urls = [
    ...new Map(links.map((link) => [link.url, link])).values(),
  ].slice(0, 100);
  const hosts = [
    ...new Set(
      urls
        .map((link) => urlHost(link.url))
        .filter((host): host is string => Boolean(host)),
    ),
  ];
  const urlFindings = runDeterministicChecks({
    ...analysisEmail(context),
    attachments: [],
  }).findings.filter((item) => item.checkId.startsWith("url."));
  const evidence: EvidenceItem[] = hosts.map((host) => ({
    actionId: "extract_urls",
    kind: "url_host",
    dedupKey: `host:${host}`,
    value: host,
    observation: "OBSERVED",
    source: "local.url_extractor",
  }));
  for (const item of urlFindings)
    evidence.push({
      actionId: "inspect_domains",
      kind: "url_flag",
      dedupKey: `rule:${item.checkId}:${item.supportingValue}`,
      value: item.supportingValue,
      observation: "SUSPICIOUS",
      source: "local.indicator_engine",
      detail: { checkId: item.checkId, severity: item.severity },
    });
  const none = urls.length === 0;
  return {
    actions: [
      performed(
        "extract_urls",
        none
          ? "The email contains no URLs."
          : `${urls.length} URL(s) across ${hosts.length} host(s).`,
        ["local.url_extractor"],
      ),
      none
        ? notApplicable("inspect_domains", "No URLs to inspect.")
        : performed(
            "inspect_domains",
            `${urlFindings.length} local URL flag(s).`,
            ["local.url_inspector"],
          ),
      none
        ? notApplicable("url_reputation", "No URLs to check.")
        : notPerformed(
            "url_reputation",
            "NOT_CONFIGURED",
            `Not performed: no URL reputation service is used in this investigation; ${urls.length} URL(s) are UNKNOWN.`,
            ["virustotal.url", "urlscan.scan"],
          ),
    ],
    evidence,
    facts: { no_urls: none },
    output: {
      urls: urls.map((link) => ({
        defanged: defangUrl(link.url),
        host: urlHost(link.url),
        visibleText: link.visibleText ?? null,
      })),
      hosts,
      localFlags: urlFindings.map((item) => item.checkId),
      perUrlVerdicts: urls.map((link) => ({
        defanged: defangUrl(link.url),
        verdict: "UNKNOWN",
      })),
    },
  };
};

const attachmentAnalysis: StageExecutor = async (context) => {
  const attachments = context.email.attachments;
  const none = attachments.length === 0;
  const unhashed = attachments.filter((item) => !item.sha256);
  const evidence: EvidenceItem[] = attachments.flatMap((item) =>
    item.sha256
      ? [
          {
            actionId: "hash_attachments",
            kind: "file_hash",
            dedupKey: `sha256:${item.sha256}`,
            value: item.sha256,
            observation: "OBSERVED" as const,
            source: "local.attachment_hash",
            detail: { fileName: item.fileName, md5: item.md5 },
          },
        ]
      : [],
  );
  const extensionFlags = runDeterministicChecks({
    ...analysisEmail(context),
    links: [],
  }).findings.filter((item) => item.checkId.startsWith("attachment."));
  for (const item of extensionFlags)
    evidence.push({
      actionId: "identify_attachments",
      kind: "attachment_flag",
      dedupKey: `rule:${item.checkId}:${item.supportingValue}`,
      value: item.supportingValue,
      observation: "SUSPICIOUS",
      source: "local.indicator_engine",
      detail: { checkId: item.checkId, severity: item.severity },
    });
  const tools = ["local.attachment_hash", "gmail.attachment_fetch"];
  // Static analysis (local, nothing executed or uploaded): bytes come from
  // the stored original message, in memory only.
  let scanned = 0;
  const unavailable: string[] = [];
  for (const [index, item] of attachments.entries()) {
    const bytes = context.loadAttachment
      ? await context.loadAttachment(index).catch(() => null)
      : null;
    if (!bytes) {
      unavailable.push(item.fileName);
      continue;
    }
    const digest = item.sha256 ?? hashAttachment(bytes).sha256;
    const result = staticScan(bytes, item.fileName, item.mimeType);
    scanned += 1;
    evidence.push({
      actionId: "static_analysis",
      kind: "static_scan",
      dedupKey: `static:${digest}`,
      value: result.trueType,
      // No static indicators is an observation, never CLEAN.
      observation: result.findings.some(
        (finding) => finding.severity === "HIGH",
      )
        ? "SUSPICIOUS"
        : "OBSERVED",
      source: "local.static_scan",
      detail: { fileName: item.fileName, typeMismatch: result.typeMismatch },
    });
    for (const finding of result.findings.filter(
      (entry) => entry.severity !== "LOW",
    ))
      evidence.push({
        actionId: "static_analysis",
        kind: "static_finding",
        dedupKey: `static:${digest}:${finding.id}`,
        value: finding.detail.slice(0, 300),
        observation: "SUSPICIOUS",
        source: "local.static_scan",
        detail: { severity: finding.severity, attachmentIndex: index },
      });
  }
  return {
    actions: [
      performed(
        "identify_attachments",
        none
          ? "The email has no attachments."
          : `${attachments.length} attachment(s); ${extensionFlags.length} extension flag(s).`,
        ["local.attachment_inventory"],
      ),
      none
        ? notApplicable("hash_attachments", "No attachments to hash.")
        : unhashed.length
          ? notPerformed(
              "hash_attachments",
              "TOOL_NOT_INTEGRATED",
              `${unhashed.length} attachment(s) were not hashed at import (Gmail on-demand fetch is not enabled yet).`,
              tools,
            )
          : performed(
              "hash_attachments",
              "All attachments were hashed in memory at import.",
              tools,
            ),
      none
        ? notApplicable("static_analysis", "No attachments to analyze.")
        : unavailable.length
          ? notPerformed(
              "static_analysis",
              "INPUT_UNAVAILABLE",
              `${scanned} of ${attachments.length} attachment(s) analyzed statically; the content of ${unavailable.length} is unavailable (the original message is not stored).`,
              ["local.static_scan"],
            )
          : performed(
              "static_analysis",
              `${scanned} attachment(s) analyzed statically (file type, structure, embedded scripts); nothing was executed or uploaded.`,
              ["local.static_scan"],
            ),
      none
        ? notApplicable("hash_reputation", "No attachment hashes to look up.")
        : notPerformed(
            "hash_reputation",
            "NOT_CONFIGURED",
            "Not performed: no file-hash reputation service is used in this investigation; verdicts are UNKNOWN.",
            ["virustotal.file_hash"],
          ),
      none
        ? notApplicable("sandbox_analysis", "No attachments to detonate.")
        : notPerformed(
            "sandbox_analysis",
            "NOT_CONFIGURED",
            "Sandbox analysis not performed (optional; requires API access and consent).",
            ["anyrun.submit"],
          ),
    ],
    evidence,
    facts: { no_attachments: none },
    output: {
      attachments: attachments.map((item) => ({
        fileName: item.fileName,
        declaredType: item.mimeType,
        sizeBytes: item.sizeBytes,
        sha256: item.sha256,
        md5: item.md5,
        verdict: "UNKNOWN",
        sandbox: "NOT_PERFORMED",
      })),
    },
  };
};

const verdict: StageExecutor = async (context) => {
  const gaps = context.priorStages.flatMap((stage) => stage.gaps);
  const evidence = context.priorStages.flatMap((stage) => stage.evidence);
  const header = prior(context, "header_analysis");
  const url = prior(context, "url_analysis");
  const senderDomain =
    (header.domains as { from?: string | null } | undefined)?.from ??
    addressDomain(context.email.sender);
  const urlHosts = Array.isArray(url.hosts)
    ? (url.hosts as string[]).slice(0, 10)
    : [];
  const sha256 = context.email.attachments.flatMap((item) =>
    item.sha256 ? [item.sha256] : [],
  );
  const similar = await context.findSimilarMessages({
    senderDomain,
    urlHosts,
    sha256,
  });
  const suspicious = evidence.filter(
    (item) =>
      item.observation === "SUSPICIOUS" || item.observation === "MALICIOUS",
  );
  return {
    actions: [
      performed(
        "correlate_findings",
        `${evidence.length} evidence item(s), ${suspicious.length} suspicious, ${gaps.filter((gap) => gap.mandatory).length} mandatory coverage gap(s).`,
        ["local.correlator"],
      ),
      performed(
        "similar_message_search",
        `${similar.length} similar stored email(s).`,
        ["local.similar_messages"],
      ),
      notPerformed(
        "classify",
        "AGENT_NOT_ENABLED",
        "Not performed: this investigation ran without AI (local collectors), so no classification was made.",
        ["agent.classifier"],
      ),
      notPerformed(
        "recommend_actions",
        "AGENT_NOT_ENABLED",
        "Not performed: this investigation ran without AI (local collectors), so no actions were recommended.",
        ["agent.recommender"],
      ),
    ],
    evidence: [],
    output: {
      classification: "UNDETERMINED",
      confidence: null,
      rationale:
        "Classification requires the AI Playbook Agent (Phase 3). Local evidence and coverage gaps are listed instead.",
      suspiciousEvidence: suspicious.map((item) => item.dedupKey),
      coverageGaps: gaps,
      similarMessages: similar,
      recommendedActions: [],
    },
  };
};

const postIncident: StageExecutor = async (context) => {
  const evidence = context.priorStages.flatMap((stage) => stage.evidence);
  const iocKinds = new Set(["ip", "url_host", "file_hash", "message_hash"]);
  const iocs = [
    ...new Map(
      evidence
        .filter((item) => iocKinds.has(item.kind))
        .map((item) => [item.dedupKey, item]),
    ).values(),
  ];
  const gaps = context.priorStages.flatMap((stage) => stage.gaps);
  const verdictOutput = prior(context, "verdict");
  return {
    actions: [
      performed("record_iocs", `${iocs.length} indicator(s) recorded.`, [
        "local.ioc_recorder",
      ]),
      performed("write_report", "Investigation report recorded.", [
        "local.report_writer",
      ]),
      notPerformed(
        "propose_blocklist_updates",
        "AGENT_NOT_ENABLED",
        "Blocklist proposals require the AI Playbook Agent (approval-gated).",
        ["agent.recommender"],
      ),
    ],
    evidence: [],
    output: {
      iocs: iocs.map((item) => ({
        kind: item.kind,
        value: item.value,
        observation: item.observation,
      })),
      report: {
        classification: verdictOutput.classification ?? "UNDETERMINED",
        stages: context.priorStages.map((stage) => ({
          stageId: stage.stageId,
          status: stage.status,
        })),
        mandatoryGaps: gaps.filter((gap) => gap.mandatory).length,
        optionalGaps: gaps.filter((gap) => !gap.mandatory).length,
        actionsTaken: [],
        note: "No containment or blocking actions are taken automatically.",
      },
    },
  };
};

export const STAGE_EXECUTORS: Record<string, StageExecutor> = {
  report_intake: reportIntake,
  initial_triage: initialTriage,
  header_analysis: headerAnalysis,
  url_analysis: urlAnalysis,
  attachment_analysis: attachmentAnalysis,
  verdict,
  post_incident: postIncident,
};
