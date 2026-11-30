/*
 * Demo investigations for the interface. No network calls and no model calls.
 *
 * - "recorded": the real recorded live DeepSeek investigation
 *   (evaluation/results/2026-11-30-live-agent-deepseek/summary.json, read
 *   unchanged). Its Indicator findings are reconstructed from the rule
 *   evidence the Playbook recorded, and the Behavioral AI did not run.
 * - every other scenario is mocked: labelled SIMULATED where tool results
 *   are involved, and built only from reserved example domains and
 *   documentation IP ranges.
 */
import recordedSummary from "../../evaluation/results/2026-11-30-live-agent-deepseek/summary.json";
import {
  assessRisk,
  type BehavioralInput,
  type IndicatorInput,
  type PlaybookInput,
  type RiskAssessment,
} from "../risk/engine";
import {
  STAGES,
  presentRun,
  type EngineSummaries,
  type InvestigationView,
  type RawRun,
} from "./view";

export const DEMO_SCENARIOS = [
  "recorded",
  "running",
  "failed",
  "timeout",
  "unavailable",
] as const;
export type DemoScenario = (typeof DEMO_SCENARIOS)[number];

export const SCENARIO_INFO: Record<
  DemoScenario,
  { label: string; origin: "RECORDED" | "MOCKED"; description: string }
> = {
  recorded: {
    label: "Recorded live investigation",
    origin: "RECORDED",
    description:
      "Real recorded run: live DeepSeek agent and live security services on a synthetic email with harmless test indicators. Indicator findings are reconstructed from the run; the Behavioral AI did not run.",
  },
  running: {
    label: "Investigation in progress",
    origin: "MOCKED",
    description:
      "Mocked run that advances stage by stage with simulated tool results.",
  },
  failed: {
    label: "Failed stage, resumable",
    origin: "MOCKED",
    description:
      "Mocked run whose URL stage failed after retries. Resume continues from the failed stage.",
  },
  timeout: {
    label: "No progress (timeout)",
    origin: "MOCKED",
    description:
      "Mocked run that stops reporting progress, to show the timeout state.",
  },
  unavailable: {
    label: "Services unavailable",
    origin: "MOCKED",
    description:
      "Mocked run with lookups not consented and a service outage: checks are missing or UNKNOWN, never safe.",
  },
};

type DemoEngines = EngineSummaries;

export type DemoData = {
  scenario: DemoScenario;
  run: InvestigationView;
  /** Later snapshots the demo client steps through (running scenario). */
  frames: { run: InvestigationView; risk: RiskAssessment | null }[];
  risk: RiskAssessment | null;
  engines: DemoEngines;
  integrations: Record<string, boolean>;
  threatIntelLookupsEnabled: boolean;
};

/* ---------- Recorded live run ---------- */

type Summary = typeof recordedSummary;

function parseTool(line: string) {
  const open = line.indexOf("(");
  const arrow = line.lastIndexOf(") -> ");
  const tool = open > 0 ? line.slice(0, open) : line.split(" ")[0];
  const status = arrow > 0 ? line.slice(arrow + 5).split(" ")[0] : "UNKNOWN";
  let args: Record<string, unknown> = {};
  try {
    args = JSON.parse(line.slice(open + 1, arrow));
  } catch {
    args = {};
  }
  return { tool, status, args };
}

function parseEvidence(line: string) {
  const match = /^(\S+) = (.*) \[(\w+)\] via (\S+)$/.exec(line);
  if (!match) return null;
  const [, dedupKey, value, observation, source] = match;
  return { kind: dedupKey.split(":")[0], dedupKey, value, observation, source };
}

export function recordedRawRun(summary: Summary = recordedSummary): RawRun {
  const [provider, model] = summary.model.split("/");
  return {
    id: "recorded-2026-11-30",
    storedEmailId: "demo-recorded",
    status: summary.securityGaps.length ? "COMPLETED_WITH_GAPS" : "COMPLETED",
    verdict: summary.verdict,
    currentOrdinal: STAGES.length,
    errorCode: summary.failure,
    engine: "AI_AGENT",
    agentProvider: provider,
    agentModel: model,
    toolMode: "live",
    simulated: false,
    allowThreatIntelLookups: true,
    allowUrlSubmission: true,
    allowFileUpload: false,
    inputTokens: summary.inputTokens,
    outputTokens: summary.outputTokens,
    createdAt: "2026-11-30T00:00:00.000Z",
    startedAt: "2026-11-30T00:00:00.000Z",
    completedAt: new Date(
      Date.parse("2026-11-30T00:00:00.000Z") + summary.durationMs,
    ).toISOString(),
    stages: summary.stages.map((stage, index) => {
      const calls = stage.toolsSelected.map(parseTool);
      const output: Record<string, unknown> = {
        decision: stage.decision,
        toolCalls: [
          ...calls.map(({ tool, status }) => ({ tool, status })),
          ...stage.rejected.map((line) => {
            const [tool, reason] = line.split(": ");
            return { tool, status: "REJECTED", reason };
          }),
        ],
      };
      for (const call of calls) {
        if (call.tool === "submit_verdict") {
          output.classification = call.args.classification;
          output.confidence = call.args.confidence;
          output.rationale = call.args.rationale;
        }
        if (call.tool === "propose_actions")
          output.recommendedActions = [
            ...((output.recommendedActions as unknown[]) ?? []),
            ...((call.args.actions as unknown[]) ?? []),
          ];
        if (call.tool === "write_report" && call.status === "OK")
          output.report = {
            summary: call.args.summary,
            lessonsLearned: call.args.lessonsLearned ?? "",
          };
      }
      return {
        stageId: stage.stageId,
        ordinal: index + 1,
        status: stage.status,
        attempts: 1,
        maxAttempts: 3,
        output,
        gaps: stage.gaps.map((line) => {
          const [actionId, rest] = line.split(":");
          return {
            actionId,
            reason: rest.split(" ")[0],
            mandatory: !rest.includes("(optional)"),
            summary: "Recorded as not performed.",
          };
        }),
        evidence: stage.evidence
          .map(parseEvidence)
          .filter((item): item is NonNullable<typeof item> => item !== null),
      };
    }),
  };
}

/* ---------- Mocked runs ---------- */

type Ev = NonNullable<RawRun["stages"][number]["evidence"]>[number];
const ev = (
  dedupKey: string,
  value: string,
  observation: string,
  source: string,
): Ev => ({
  kind: dedupKey.split(":")[0],
  dedupKey,
  value,
  observation,
  source,
});

const MOCK_EVIDENCE: Record<string, Ev[]> = {
  report_intake: [
    ev(
      "sender:billing.example",
      "Accounts <ap@billing.example>",
      "OBSERVED",
      "local.email_metadata",
    ),
  ],
  initial_triage: [
    ev(
      "rule:content.payment_request",
      "updated bank details",
      "SUSPICIOUS",
      "local.indicator_engine",
    ),
  ],
  header_analysis: [
    ev("ip:192.0.2.44", "192.0.2.44", "OBSERVED", "local.header_parser"),
    ev("authverify:dmarc", "FAIL", "SUSPICIOUS", "mock.dns"),
    ev(
      "iprep:192.0.2.44",
      "SUSPICIOUS",
      "SUSPICIOUS",
      "mock.abuseipdb+mock.ipinfo",
    ),
  ],
  url_analysis: [
    ev(
      "host:billing-portal.example",
      "billing-portal.example",
      "OBSERVED",
      "local.url_extractor",
    ),
    ev(
      "urlrep:https://billing-portal.example/pay",
      "SUSPICIOUS",
      "SUSPICIOUS",
      "mock.virustotal",
    ),
  ],
  attachment_analysis: [],
  verdict: [],
  post_incident: [],
};

function mockRun(
  id: string,
  status: string,
  reached: number,
  overrides: (stage: RawRun["stages"][number]) => RawRun["stages"][number] = (
    s,
  ) => s,
  extra: Partial<RawRun> = {},
): RawRun {
  return {
    id,
    storedEmailId: "demo-mocked",
    status,
    verdict: null,
    currentOrdinal: reached,
    errorCode: null,
    engine: "AI_AGENT",
    agentProvider: "scripted",
    agentModel: "reference-policy-1",
    toolMode: "mock",
    simulated: true,
    allowThreatIntelLookups: true,
    allowUrlSubmission: false,
    allowFileUpload: false,
    inputTokens: 0,
    outputTokens: 0,
    createdAt: "2026-11-30T09:00:00.000Z",
    startedAt: "2026-11-30T09:00:01.000Z",
    completedAt: null,
    stages: STAGES.map((definition, index) =>
      overrides({
        stageId: definition.id,
        ordinal: index + 1,
        status:
          index + 1 < reached
            ? "COMPLETED"
            : index + 1 === reached
              ? "RUNNING"
              : "PENDING",
        attempts: index + 1 <= reached ? 1 : 0,
        maxAttempts: 3,
        output:
          index + 1 < reached
            ? {
                decision: index === 3 ? "YES" : "NOT_APPLICABLE",
                stageSummary: `Simulated ${definition.name.toLowerCase()} finished.`,
                toolCalls: (MOCK_EVIDENCE[definition.id] ?? []).map((item) => ({
                  tool: item.source.replace(/^(mock|local)\./, ""),
                  status: "OK",
                  simulated: item.source.startsWith("mock."),
                })),
              }
            : {},
        evidence: index + 1 < reached ? MOCK_EVIDENCE[definition.id] : [],
        gaps: [],
      }),
    ),
    ...extra,
  };
}

function runningFrames(id = "mock-running"): RawRun[] {
  const frames = [1, 2, 3, 4, 5, 6, 7].map((reached) =>
    mockRun(id, "RUNNING", reached),
  );
  const done = mockRun(
    id,
    "COMPLETED",
    8,
    (stage) =>
      stage.stageId === "verdict"
        ? {
            ...stage,
            status: "COMPLETED",
            output: {
              ...(stage.output as object),
              classification: "MALICIOUS_PHISHING",
              confidence: "MEDIUM",
              rationale:
                "Simulated: DMARC failed, the sending IP has abuse reports, and the payment link is flagged. All three results are simulated.",
              recommendedActions: [
                {
                  type: "QUARANTINE_MESSAGE",
                  target: "this message",
                  reason: "Simulated payment-fraud indicators.",
                  evidenceRefs: ["authverify:dmarc"],
                },
              ],
            },
          }
        : stage.stageId === "post_incident"
          ? {
              ...stage,
              output: {
                ...(stage.output as object),
                report: {
                  summary:
                    "Simulated investigation: payment-change request with failing DMARC and a flagged link.",
                  lessonsLearned: "Verify bank-detail changes by phone.",
                },
              },
            }
          : stage,
    { verdict: "MALICIOUS_PHISHING", completedAt: "2026-11-30T09:00:12.000Z" },
  );
  return [...frames, done];
}

function failedRun(): RawRun {
  return mockRun(
    "mock-failed",
    "FAILED",
    4,
    (stage) =>
      stage.stageId === "url_analysis"
        ? {
            ...stage,
            status: "FAILED",
            attempts: 3,
            errorCode: "SERVICE_UNAVAILABLE",
            gaps: [
              {
                actionId: "url_reputation",
                mandatory: true,
                reason: "SERVICE_UNAVAILABLE",
                summary:
                  "The URL reputation service did not answer after 3 attempts.",
              },
            ],
          }
        : stage,
    { errorCode: "STAGE_FAILED" },
  );
}

function unavailableRun(): RawRun {
  const gap = (actionId: string, reason: string, summary: string) => ({
    actionId,
    mandatory: true,
    reason,
    summary,
  });
  return mockRun(
    "mock-unavailable",
    "COMPLETED_WITH_GAPS",
    8,
    (stage) => {
      switch (stage.stageId) {
        case "header_analysis":
          return {
            ...stage,
            status: "COMPLETED_WITH_GAPS",
            evidence: [
              ev(
                "ip:192.0.2.44",
                "192.0.2.44",
                "OBSERVED",
                "local.header_parser",
              ),
              ev("authverify:dmarc", "TEMPERROR", "UNKNOWN", "dns"),
            ],
            gaps: [
              gap(
                "ip_reputation",
                "CONSENT_REQUIRED",
                "Indicator lookups are turned off.",
              ),
            ],
          };
        case "url_analysis":
          return {
            ...stage,
            status: "COMPLETED_WITH_GAPS",
            evidence: [
              ev(
                "host:billing-portal.example",
                "billing-portal.example",
                "OBSERVED",
                "local.url_extractor",
              ),
            ],
            gaps: [
              gap(
                "url_reputation",
                "SERVICE_UNAVAILABLE",
                "VirusTotal and urlscan.io did not answer.",
              ),
            ],
          };
        case "verdict":
          return {
            ...stage,
            output: {
              ...(stage.output as object),
              classification: "INCONCLUSIVE",
              confidence: "LOW",
              rationale:
                "Key checks were not performed or returned UNKNOWN, so safety is not established.",
            },
          };
        default:
          return stage;
      }
    },
    {
      verdict: "INCONCLUSIVE",
      allowThreatIntelLookups: false,
      completedAt: "2026-11-30T09:00:09.000Z",
    },
  );
}

/* ---------- Risk inputs ---------- */

function playbookInput(view: InvestigationView): PlaybookInput | null {
  if (!["COMPLETED", "COMPLETED_WITH_GAPS"].includes(view.status)) return null;
  return {
    runId: view.runId,
    status: view.status,
    verdict: view.verdict,
    confidence: view.verdictConfidence,
    evidence: view.stages.flatMap((stage) =>
      stage.evidence.map((item) => ({
        dedupKey: item.key,
        kind: item.kind,
        value: item.value,
        observation: item.observation,
        source: item.source,
        simulated: item.provenance === "SIMULATED",
      })),
    ),
    securityGaps: view.missingChecks
      .filter((gap) => gap.mandatory)
      .map((gap) => `${gap.action}:${gap.reason}`),
    unknownEvidence: view.unknownResults.map((item) => item.key),
    documentationGaps: [],
  };
}

const RECORDED_FINDINGS: DemoEngines["indicator"]["findings"] = [
  {
    checkId: "sender.reply_to_domain_mismatch",
    severity: "MEDIUM",
    explanation: "Replies go to a different domain than the sender.",
    supportingValue: "example.com -> example.org",
  },
  {
    checkId: "content.urgency_or_credentials",
    severity: "MEDIUM",
    explanation: "The message pressures the reader to act urgently.",
    supportingValue: "URGENT",
  },
  {
    checkId: "url.visible_destination_mismatch",
    severity: "HIGH",
    explanation:
      "The link text shows a different destination than the real link.",
    supportingValue: "mail.example.org -> example.com",
  },
];
const MOCK_FINDINGS: DemoEngines["indicator"]["findings"] = [
  {
    checkId: "content.payment_request",
    severity: "MEDIUM",
    explanation: "The message asks to change payment or bank details.",
    supportingValue: "updated bank details",
  },
];
const MOCK_BEHAVIORAL: NonNullable<DemoEngines["behavioral"]> = {
  origin: "MOCKED",
  classification: "SUSPICIOUS",
  aiScore: 62,
  confidence: "MEDIUM",
  overview:
    "Mocked Behavioral AI result: an unexpected request to change supplier bank details.",
  evidence: [
    { label: "Payment change request", value: "updated bank details" },
  ],
};

function riskFor(view: InvestigationView, engines: DemoEngines) {
  const behavioral: BehavioralInput | null = engines.behavioral
    ? {
        classification: engines.behavioral.classification,
        aiScore: engines.behavioral.aiScore,
        confidence: engines.behavioral.confidence,
        evidence: engines.behavioral.evidence.map((item) => ({
          source: "BODY",
          label: item.label,
          exactValue: item.value,
        })),
        humanReviewRecommended: false,
        userMarkedNotThreat: false,
      }
    : null;
  const indicator: IndicatorInput = {
    origin: "REPORT",
    findings: engines.indicator.findings.map((item) => ({
      checkId: item.checkId,
      severity: item.severity,
      supportingValue: item.supportingValue,
    })),
  };
  return assessRisk({
    behavioral,
    indicator,
    playbook: playbookInput(view),
    attachments:
      view.runId === "recorded-2026-11-30"
        ? [
            {
              fileName: "invoice.pdf",
              sha256:
                "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
            },
          ]
        : [],
  });
}

const INTEGRATIONS_LIVE = {
  virustotal: true,
  urlscan: true,
  abuseipdb: true,
  ipinfo: true,
  anyrun: false,
  emailAuthentication: true,
};

export function demoData(scenario: DemoScenario): DemoData {
  if (scenario === "recorded") {
    const run = presentRun(recordedRawRun());
    const engines: DemoEngines = {
      behavioral: null,
      indicator: { origin: "RECONSTRUCTED", findings: RECORDED_FINDINGS },
    };
    return {
      scenario,
      run,
      frames: [],
      risk: riskFor(run, engines),
      engines,
      integrations: INTEGRATIONS_LIVE,
      threatIntelLookupsEnabled: true,
    };
  }
  const engines: DemoEngines = {
    behavioral: MOCK_BEHAVIORAL,
    indicator: { origin: "MOCKED", findings: MOCK_FINDINGS },
  };
  const raw =
    scenario === "running"
      ? runningFrames()
      : scenario === "failed"
        ? [failedRun(), ...runningFrames("mock-failed").slice(3)]
        : scenario === "timeout"
          ? [mockRun("mock-timeout", "RUNNING", 3)]
          : [unavailableRun()];
  const views = raw.map(presentRun);
  return {
    scenario,
    run: views[0],
    frames: views.slice(1).map((view) => ({
      run: view,
      risk: riskFor(view, engines),
    })),
    risk: riskFor(views[0], engines),
    engines,
    integrations:
      scenario === "unavailable"
        ? { ...INTEGRATIONS_LIVE, urlscan: false }
        : INTEGRATIONS_LIVE,
    threatIntelLookupsEnabled: scenario !== "unavailable",
  };
}

export type { DemoEngines };
