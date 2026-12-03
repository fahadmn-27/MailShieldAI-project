/*
 * Investigation view model: turns a stored Playbook run into what the browser
 * may see. It is pure and safe to import anywhere.
 *
 * What is removed on purpose:
 * - the agent's turn-by-turn model text (`trace`) and tool arguments, which
 *   are internal reasoning and can repeat email content;
 * - free text is cut to a short length.
 * What is kept: stage status, tool names and outcomes, verified evidence,
 * the short structured summaries the agent had to submit, coverage gaps,
 * proposed actions (always pending approval), and the final report.
 */

export type Provenance =
  | "LIVE" // a real external service answered
  | "LOCAL" // computed locally from the stored message
  | "SIMULATED" // a mock backend answered (development and tests only)
  | "UNKNOWN" // a check ran but gave no usable answer
  | "UNAVAILABLE"; // a check could not run (no key, no consent, outage, limit)

export const PROVENANCE_LABEL: Record<Provenance, string> = {
  LIVE: "Live result",
  LOCAL: "Local analysis",
  SIMULATED: "Simulated (not real)",
  UNKNOWN: "UNKNOWN (unverified)",
  UNAVAILABLE: "Not performed",
};

export type Provider = {
  id: "virustotal" | "urlscan" | "abuseipdb" | "ipinfo" | "anyrun" | "dns";
  name: string;
  attribution: string;
  href: string;
};

/** Attribution and terms shown wherever a provider's data is displayed. */
export const PROVIDERS: Record<Provider["id"], Provider> = {
  virustotal: {
    id: "virustotal",
    name: "VirusTotal",
    attribution:
      "Reputation data from VirusTotal (public API, non-commercial use).",
    href: "https://www.virustotal.com/",
  },
  urlscan: {
    id: "urlscan",
    name: "urlscan.io",
    attribution: "URL scan results from urlscan.io (private scans).",
    href: "https://urlscan.io/",
  },
  abuseipdb: {
    id: "abuseipdb",
    name: "AbuseIPDB",
    attribution: "IP abuse reports from AbuseIPDB.",
    href: "https://www.abuseipdb.com/",
  },
  ipinfo: {
    id: "ipinfo",
    name: "IPinfo",
    attribution: "IP address data powered by IPinfo (IPinfo Lite).",
    href: "https://ipinfo.io/",
  },
  anyrun: {
    id: "anyrun",
    name: "ANY.RUN",
    attribution: "Sandbox results from ANY.RUN.",
    href: "https://any.run/",
  },
  dns: {
    id: "dns",
    name: "DNS",
    attribution:
      "SPF, DKIM, and DMARC verified against public DNS (mailauth, MIT).",
    href: "https://github.com/postalsys/mailauth",
  },
};

export const STAGES = [
  { id: "report_intake", name: "Report intake" },
  { id: "initial_triage", name: "Initial triage" },
  { id: "header_analysis", name: "Header analysis" },
  { id: "url_analysis", name: "URL and link analysis" },
  { id: "attachment_analysis", name: "Attachment analysis" },
  { id: "verdict", name: "Verdict" },
  { id: "post_incident", name: "Documentation" },
] as const;

export const TERMINAL_STATUSES = [
  "COMPLETED",
  "COMPLETED_WITH_GAPS",
  "FAILED",
  "CANCELLED",
] as const;

const GAP_TEXT: Record<string, string> = {
  TOOL_NOT_INTEGRATED: "No integration for this check",
  AGENT_NOT_ENABLED: "The AI agent was not enabled",
  NOT_CONFIGURED: "Service not configured",
  CONSENT_REQUIRED: "Your consent is required",
  SERVICE_UNAVAILABLE: "Service unavailable",
  RATE_LIMITED: "Rate limit reached",
  TOOL_ERROR: "The check failed",
  INPUT_UNAVAILABLE: "Required input was not available",
  ACTION_NOT_REPORTED: "The agent did not report this check",
};

export type EvidenceView = {
  key: string;
  kind: string;
  value: string;
  observation: string;
  source: string;
  provenance: Provenance;
  providers: Provider["id"][];
};

export type ToolUseView = {
  tool: string;
  status: "OK" | "REJECTED" | "ERROR" | "UNAVAILABLE" | "UNKNOWN";
  /** Machine reason code for a rejection or failure, never model text. */
  reason: string | null;
  simulated: boolean;
};

export type GapView = {
  action: string;
  mandatory: boolean;
  reason: string;
  reasonText: string;
  summary: string;
};

export type ActionView = {
  id: string;
  type: string;
  target: string;
  reason: string;
  evidenceRefs: string[];
  status: "PENDING_APPROVAL" | "APPROVED" | "DECLINED";
};

export type StageView = {
  id: string;
  name: string;
  ordinal: number;
  status: string;
  attempts: number;
  maxAttempts: number;
  nextAttemptAt: string | null;
  errorCode: string | null;
  decision: string | null;
  summary: string | null;
  toolsSelected: string[];
  toolUses: ToolUseView[];
  evidence: EvidenceView[];
  gaps: GapView[];
  actions: { id: string; outcome: string; summary: string }[];
};

export type InvestigationView = {
  runId: string;
  emailId: string;
  status: string;
  active: boolean;
  verdict: string | null;
  verdictConfidence: string | null;
  verdictRationale: string | null;
  currentStage: string | null;
  progress: { done: number; total: number };
  engine: string;
  agent: { provider: string | null; model: string | null };
  toolMode: "live" | "mock" | "unavailable";
  /**
   * External services this run actually contacted (from its evidence and
   * attempted DNS verification), not what is configured.
   */
  servicesUsed: Provider["id"][];
  simulated: boolean;
  consent: {
    threatIntelLookups: boolean;
    urlSubmission: boolean;
    fileUpload: boolean;
  };
  errorCode: string | null;
  stages: StageView[];
  missingChecks: GapView[];
  unknownResults: EvidenceView[];
  rejectedCalls: { stage: string; tool: string; reason: string }[];
  recommendedActions: ActionView[];
  report: { summary: string; lessonsLearned: string } | null;
  providersUsed: Provider["id"][];
  usage: { inputTokens: number; outputTokens: number };
  createdAt: string;
  startedAt: string | null;
  completedAt: string | null;
};

/** What the page knows about the two other engines, with where it came from. */
export type EngineSummaries = {
  behavioral: {
    origin: "LIVE" | "MOCKED";
    classification: string;
    aiScore: number;
    confidence: "LOW" | "MEDIUM" | "HIGH";
    overview: string;
    evidence: { label: string; value: string }[];
  } | null;
  indicator: {
    origin: "LOCAL" | "RECONSTRUCTED" | "MOCKED";
    findings: {
      checkId: string;
      severity: "LOW" | "MEDIUM" | "HIGH";
      explanation: string;
      supportingValue: string;
    }[];
  };
};

/* ---------- Helpers ---------- */

const clip = (value: unknown, max: number) => {
  const text = typeof value === "string" ? value : "";
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
};
const iso = (value: unknown) =>
  value instanceof Date
    ? value.toISOString()
    : typeof value === "string"
      ? value
      : null;
const record = (value: unknown): Record<string, unknown> =>
  value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
const list = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);

export function providersOf(source: string): Provider["id"][] {
  const base = source.replace(/^mock\./, "").toLowerCase();
  const ids = Object.keys(PROVIDERS) as Provider["id"][];
  return ids.filter((id) => base.split(/[+.,\s]/).includes(id));
}

/** Where a piece of evidence came from, stated plainly. */
export function provenanceOf(source: string, observation: string): Provenance {
  if (source.startsWith("mock.") || source.includes("+mock."))
    return "SIMULATED";
  if (observation === "UNKNOWN") return "UNKNOWN";
  if (source.startsWith("local.") || source === "local") return "LOCAL";
  return providersOf(source).length ? "LIVE" : "LOCAL";
}

export function gapText(reason: string) {
  return GAP_TEXT[reason] ?? "Not performed";
}

/** Tools of performed and not-performed local actions (not-applicable ones did not run). */
function localToolUses(actions: unknown): ToolUseView[] {
  return list(actions).flatMap((value) => {
    const action = record(value);
    if (action.outcome !== "PERFORMED" && action.outcome !== "NOT_PERFORMED")
      return [];
    return list(action.tools)
      .filter((tool): tool is string => typeof tool === "string")
      .map((tool) => ({
        tool,
        status:
          action.outcome === "PERFORMED"
            ? ("OK" as const)
            : ("UNAVAILABLE" as const),
        reason:
          action.outcome === "PERFORMED" ||
          typeof action.reason !== "string" ||
          !/^[A-Z0-9_]{2,64}$/.test(action.reason)
            ? null
            : action.reason,
        simulated: false,
      }));
  });
}

function toolUse(value: unknown): ToolUseView | null {
  const call = record(value);
  if (typeof call.tool !== "string") return null;
  const status = String(call.status ?? "").toUpperCase();
  return {
    tool: call.tool,
    status:
      status === "OK" || status === "ACCEPTED"
        ? "OK"
        : status.startsWith("REJECT")
          ? "REJECTED"
          : status === "ERROR" || status === "FAILED"
            ? "ERROR"
            : status === "UNAVAILABLE"
              ? "UNAVAILABLE"
              : "UNKNOWN",
    reason:
      [call.reason, call.note].find(
        (item): item is string =>
          typeof item === "string" && /^[A-Z0-9_]{2,64}$/.test(item),
      ) ?? null,
    simulated: Boolean(call.simulated),
  };
}

const ACTION_ID = /^[A-Za-z0-9_-]{1,64}$/;

/* ---------- Presenter ---------- */

type RawStage = {
  stageId: string;
  ordinal: number;
  status: string;
  attempts?: number;
  maxAttempts?: number;
  nextAttemptAt?: Date | string | null;
  actions?: unknown;
  gaps?: unknown;
  output?: unknown;
  errorCode?: string | null;
  evidence?: {
    actionId?: string;
    kind: string;
    dedupKey: string;
    value: string;
    observation: string;
    source: string;
  }[];
};
export type RawRun = {
  id: string;
  storedEmailId: string;
  status: string;
  verdict: string | null;
  currentOrdinal: number;
  errorCode: string | null;
  engine: string;
  agentProvider: string | null;
  agentModel: string | null;
  toolMode: string;
  simulated: boolean;
  allowThreatIntelLookups: boolean;
  allowUrlSubmission: boolean;
  allowFileUpload: boolean;
  inputTokens: number;
  outputTokens: number;
  createdAt: Date | string;
  startedAt: Date | string | null;
  completedAt: Date | string | null;
  stages: RawStage[];
  events?: { type: string; detail?: unknown }[];
};

export function presentRun(run: RawRun): InvestigationView {
  const decisions = new Map<string, "APPROVED" | "DECLINED">();
  for (const item of run.events ?? []) {
    const detail = record(item.detail);
    if (
      (item.type === "USER_ACTION_APPROVED" ||
        item.type === "USER_ACTION_DECLINED") &&
      typeof detail.actionId === "string"
    )
      decisions.set(
        detail.actionId,
        item.type === "USER_ACTION_APPROVED" ? "APPROVED" : "DECLINED",
      );
  }

  const stages: StageView[] = STAGES.map((definition, index) => {
    const raw = run.stages.find((stage) => stage.stageId === definition.id);
    const output = record(raw?.output);
    const agentToolUses = list(output.toolCalls)
      .map(toolUse)
      .filter((item): item is ToolUseView => item !== null);
    // Local collectors (no AI) record their tools on each action instead.
    const toolUses = (
      agentToolUses.length || run.engine === "AI_AGENT"
        ? agentToolUses
        : localToolUses(raw?.actions)
    ).slice(0, 40);
    const evidence = (raw?.evidence ?? []).slice(0, 60).map((item) => ({
      key: clip(item.dedupKey, 160),
      kind: clip(item.kind, 40),
      value: clip(item.value, 240),
      observation: item.observation,
      source: clip(item.source, 60),
      provenance: provenanceOf(item.source, item.observation),
      providers: providersOf(item.source),
    }));
    const gaps = list(raw?.gaps).map((value) => {
      const gap = record(value);
      const reason = String(gap.reason ?? "");
      return {
        action: clip(gap.actionId, 64),
        mandatory: Boolean(gap.mandatory),
        reason,
        reasonText: gapText(reason),
        summary: clip(gap.summary, 240),
      };
    });
    return {
      id: definition.id,
      name: definition.name,
      ordinal: index + 1,
      status: raw?.status ?? "PENDING",
      attempts: raw?.attempts ?? 0,
      maxAttempts: raw?.maxAttempts ?? 0,
      nextAttemptAt: iso(raw?.nextAttemptAt),
      errorCode: raw?.errorCode ?? null,
      decision:
        typeof output.decision === "string" && output.decision !== "UNKNOWN"
          ? clip(output.decision, 40)
          : null,
      // The short summary the agent had to submit with complete_stage, not
      // its reasoning transcript.
      summary: clip(output.stageSummary ?? output.summary, 400) || null,
      toolsSelected: [
        ...new Set(
          list(raw?.actions).flatMap((value) =>
            list(record(value).tools).filter(
              (tool): tool is string => typeof tool === "string",
            ),
          ),
        ),
      ],
      toolUses,
      evidence,
      gaps,
      actions: list(raw?.actions).map((value) => {
        const action = record(value);
        return {
          id: clip(action.actionId, 64),
          outcome: String(action.outcome ?? ""),
          summary: clip(action.summary, 240),
        };
      }),
    };
  });

  const verdictOutput = record(
    run.stages.find((stage) => stage.stageId === "verdict")?.output,
  );
  const postOutput = record(
    run.stages.find((stage) => stage.stageId === "post_incident")?.output,
  );
  const proposals = [
    ...list(verdictOutput.recommendedActions),
    ...list(postOutput.recommendedActions),
  ];
  const recommendedActions: ActionView[] = proposals
    .map((value, index) => {
      const action = record(value);
      const id = `a${index + 1}`;
      return {
        id,
        type: clip(action.type, 40),
        target: clip(action.target, 160),
        reason: clip(action.reason, 300),
        evidenceRefs: list(action.evidenceRefs)
          .filter((ref): ref is string => typeof ref === "string")
          .slice(0, 12),
        // Nothing is ever executed automatically: the default is pending.
        status: decisions.get(id) ?? ("PENDING_APPROVAL" as const),
      };
    })
    .filter((action) => action.type && ACTION_ID.test(action.id))
    // The agent may propose the same action twice (verdict and documentation).
    .filter(
      (action, index, all) =>
        all.findIndex(
          (other) =>
            other.type === action.type && other.target === action.target,
        ) === index,
    );

  const report = record(postOutput.report);
  const allEvidence = stages.flatMap((stage) => stage.evidence);
  const terminal = (TERMINAL_STATUSES as readonly string[]).includes(
    run.status,
  );
  const current = terminal
    ? null
    : (stages.find((stage) => stage.ordinal === run.currentOrdinal)?.id ??
      null);

  return {
    runId: run.id,
    emailId: run.storedEmailId,
    status: run.status,
    active: !terminal,
    verdict: run.verdict,
    verdictConfidence:
      typeof verdictOutput.confidence === "string"
        ? verdictOutput.confidence
        : null,
    verdictRationale: clip(verdictOutput.rationale, 1200) || null,
    currentStage: current,
    progress: {
      done: stages.filter((stage) =>
        ["COMPLETED", "COMPLETED_WITH_GAPS"].includes(stage.status),
      ).length,
      total: STAGES.length,
    },
    engine: run.engine,
    agent: { provider: run.agentProvider, model: run.agentModel },
    toolMode:
      run.toolMode === "live" || run.toolMode === "mock"
        ? run.toolMode
        : "unavailable",
    servicesUsed: [
      ...new Set([
        ...allEvidence
          .filter((item) => item.provenance !== "SIMULATED")
          .flatMap((item) => item.providers),
        // DNS verification that was attempted counts even if it failed.
        ...(run.stages.some((stage) =>
          list(stage.actions).some((value) => {
            const action = record(value);
            return (
              action.actionId === "verify_authentication" &&
              (action.outcome === "PERFORMED" ||
                action.reason === "SERVICE_UNAVAILABLE")
            );
          }),
        )
          ? (["dns"] as const)
          : []),
      ]),
    ],
    simulated:
      run.simulated ||
      allEvidence.some((item) => item.provenance === "SIMULATED"),
    consent: {
      threatIntelLookups: run.allowThreatIntelLookups,
      urlSubmission: run.allowUrlSubmission,
      fileUpload: run.allowFileUpload,
    },
    errorCode: run.errorCode,
    stages,
    missingChecks: stages.flatMap((stage) => stage.gaps),
    unknownResults: allEvidence.filter((item) => item.provenance === "UNKNOWN"),
    rejectedCalls: stages.flatMap((stage) =>
      stage.toolUses
        .filter((use) => use.status === "REJECTED")
        .map((use) => ({
          stage: stage.name,
          tool: use.tool,
          reason: use.reason ?? "REJECTED",
        })),
    ),
    recommendedActions,
    report:
      typeof report.summary === "string"
        ? {
            summary: clip(report.summary, 2000),
            lessonsLearned: clip(report.lessonsLearned, 1000),
          }
        : null,
    providersUsed: [
      ...new Set(
        allEvidence
          .filter((item) => item.provenance !== "SIMULATED")
          .flatMap((item) => item.providers),
      ),
    ],
    usage: { inputTokens: run.inputTokens, outputTokens: run.outputTokens },
    createdAt: iso(run.createdAt) ?? "",
    startedAt: iso(run.startedAt),
    completedAt: iso(run.completedAt),
  };
}

/* ---------- Messages for API error codes ---------- */

export const ERROR_TEXT: Record<string, string> = {
  PLAYBOOK_DISABLED: "Playbook investigations are not enabled.",
  AUTH_REQUIRED: "Sign in again to continue.",
  INVALID_ORIGIN: "The request was blocked for security reasons.",
  INVALID_REQUEST: "The request was not valid.",
  EMAIL_NOT_FOUND: "This email is no longer available.",
  PLAYBOOK_RUN_NOT_FOUND: "This investigation is no longer available.",
  PLAYBOOK_ACTIVE_LIMIT_REACHED:
    "You already have the maximum number of investigations running. Wait for one to finish.",
  PLAYBOOK_RUN_NOT_RETRYABLE: "This investigation cannot be resumed.",
  PLAYBOOK_RUN_NOT_ACTIVE: "This investigation is no longer running.",
  ACTION_NOT_FOUND: "That recommended action no longer exists.",
  ACTION_ALREADY_DECIDED: "You already decided on this action.",
  PLAYBOOK_OPERATION_FAILED: "Something went wrong. Try again.",
  NETWORK_ERROR: "MailShield could not be reached. Check your connection.",
};
export const errorText = (code: string | null | undefined) =>
  ERROR_TEXT[code ?? ""] ?? ERROR_TEXT.PLAYBOOK_OPERATION_FAILED;
