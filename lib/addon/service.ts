import "server-only";
import { prisma } from "../db";
import { appOrigin } from "../server-env";
import { startDeepCheck } from "../deep-check/service";
import { drivePlaybookRun } from "../playbook/orchestrator";
import { DEEP_CHECK_STATE_TEXT, deepCheckState } from "../deep-check-state";
import { aiApprovedForSource } from "../ai-gate";
import {
  analysisProviderConfigured,
  selectedAnalysisProvider,
} from "../analysis/provider-config";
import {
  agentProviderConfigured,
  selectedAgentProvider,
} from "../playbook/agent/providers/config";
import { card, requestScopes } from "./cards";
import { createLinkNonce, linkedUserFor } from "./link";
import {
  REDUCED_MODE_GAPS,
  fetchOpenedMessage,
  findStoredAddonMessage,
  storeAddonMessage,
} from "./ingest";
import {
  ADDON_REQUIRED_SCOPES,
  missingScopes,
  type AddonEvent,
  type AddonUser,
} from "./verify";

/*
 * Phase 6.5: Gmail Add-on handlers. Opening the add-on reads nothing from
 * the email. Only the "Send and analyze" click (explicit consent) fetches the
 * opened email once, stores it encrypted, and starts the Deep Check in the
 * background; the card returns within Google's 30-second limit and the user
 * refreshes for progress. AI engines receive add-on content only from
 * providers approved for Google Workspace data (lib/ai-gate.ts).
 */

export const ADDON_CONSENT_VERSION = "gmail-addon-consent-1";

export type Background = (work: () => Promise<unknown>) => void;

function endpoint(action: string) {
  return `${appOrigin()}/api/addon/gmail/${action}`;
}

/** What the consent card says about AI, per engine, from live configuration. */
export function aiStatement(
  env: Record<string, string | undefined> = process.env,
) {
  const behavioral = analysisProviderConfigured(env)
    ? selectedAnalysisProvider(env)
    : null;
  const agent = agentProviderConfigured(env)
    ? selectedAgentProvider(env)
    : null;
  const approved = [
    behavioral && aiApprovedForSource("GMAIL_ADDON", behavioral, env)
      ? `the Behavioral AI (${behavioral})`
      : null,
    agent && aiApprovedForSource("GMAIL_ADDON", agent, env)
      ? `the AI Playbook Agent (${agent})`
      : null,
  ].filter(Boolean);
  if (approved.length === 2)
    return `${approved.join(" and ")} analyze it, using AI providers approved for Gmail data that do not train on it.`;
  if (approved.length === 1)
    return `${approved[0]} analyzes it, using an AI provider approved for Gmail data that does not train on it. The other AI engine is not used for Gmail messages.`;
  return "AI is not used for Gmail messages yet: MailShield's rule-based Indicator Engine, its investigation playbook, and the Unified Risk Engine analyze it.";
}

function connectCard(user: AddonUser) {
  const nonce = createLinkNonce(user.sub, user.email);
  return card(
    "Connect MailShield",
    [
      "This Google account is not connected to a MailShield account yet.",
      "Open the link, sign in to MailShield with the same Google account, and confirm. The add-on cannot send anything until you do.",
    ],
    [
      {
        label: "Connect to MailShield",
        openLink: `${appOrigin()}/link/gmail-addon?nonce=${encodeURIComponent(nonce)}`,
      },
    ],
  );
}

function reducedLines() {
  return [
    `Not examined: ${REDUCED_MODE_GAPS.join("; ")}.`,
    "For a full analysis, download the message as .eml and upload it on the MailShield website.",
  ];
}

/** Homepage and opened-email trigger: nothing is read from the email. */
export async function handleOpen(event: AddonEvent, user: AddonUser) {
  const userId = await linkedUserFor(user.sub);
  if (!userId) return connectCard(user);
  if (!event.gmail?.messageId)
    return card("MailShield", [
      "Open an email, then choose Deep Check to have MailShield investigate it.",
    ]);
  return card(
    "MailShield Deep Check",
    [
      "Nothing from this email has been read.",
      "Deep Check sends this email (headers, text, links, and attachments) to your MailShield account, stored encrypted and deleted after 30 days.",
      aiStatement(),
      "Links are not submitted to scanning services and attachments are not uploaded.",
    ],
    [
      { label: "Send and analyze", action: endpoint("start") },
      { label: "Show result", action: endpoint("status") },
    ],
    { subtitle: "Reads only this email, only after you click" },
  );
}

/** The consent click: one fetch, encrypted storage, background Deep Check. */
export async function handleStart(
  event: AddonEvent,
  user: AddonUser,
  background: Background,
) {
  const userId = await linkedUserFor(user.sub);
  if (!userId) return connectCard(user);
  const missing = missingScopes(event);
  if (missing.length) return requestScopes(missing);
  const gmailMessageId = event.gmail?.messageId;
  if (!gmailMessageId) throw new Error("ADDON_NO_MESSAGE");
  // Sent before: no second Gmail fetch; show the existing Deep Check.
  const previous = await findStoredAddonMessage(userId, gmailMessageId);
  if (previous) {
    const started = await prisma.deepCheckAuthorization.count({
      where: { userId, storedEmailId: previous.emailId },
    });
    if (started) return handleStatus(event, user);
  }
  let stored: { emailId: string; mode: "RAW" | "PARSED" };
  if (previous) stored = previous;
  else {
    let fetched;
    try {
      fetched = await fetchOpenedMessage(event);
    } catch (error) {
      // Google shows its permission prompt for the add-on's own scopes.
      if (error instanceof Error && error.message === "ADDON_SCOPE_MISSING")
        return requestScopes(ADDON_REQUIRED_SCOPES);
      throw error;
    }
    stored = await storeAddonMessage(userId, gmailMessageId, fetched);
  }
  background(async () => {
    let driving: Promise<unknown> | null = null;
    await startDeepCheck(userId, stored.emailId, {
      allowUrlSubmission: false,
      allowFileUpload: false,
      behavioral: true,
      playbook: true,
      origin: "GMAIL_ADDON",
      consentVersion: ADDON_CONSENT_VERSION,
      onPlaybookStarted: (runId) => {
        driving = drivePlaybookRun(runId, Date.now() + 285_000).catch(() =>
          console.error("Add-on Deep Check could not be advanced", { runId }),
        );
      },
    }).catch((error) =>
      console.error("Add-on Deep Check could not start", {
        code:
          error instanceof Error && /^[A-Z0-9_]{1,60}$/.test(error.message)
            ? error.message
            : "INTERNAL",
      }),
    );
    if (driving) await driving;
  });
  return card(
    "Deep Check started",
    [
      stored.mode === "RAW"
        ? "MailShield received this email (the original message) and started the investigation."
        : "MailShield received this email in reduced form and started a REDUCED Deep Check.",
      ...(stored.mode === "RAW" ? [] : reducedLines()),
      "It usually takes one to two minutes. Use Show result to see progress.",
    ],
    [
      { label: "Show result", action: endpoint("status") },
      {
        label: "Open full report",
        openLink: `${appOrigin()}/emails/${stored.emailId}`,
      },
    ],
    { replace: true },
  );
}

/** Progress and the unified result for the opened email. */
export async function handleStatus(event: AddonEvent, user: AddonUser) {
  const userId = await linkedUserFor(user.sub);
  if (!userId) return connectCard(user);
  const gmailMessageId = event.gmail?.messageId;
  const email = gmailMessageId
    ? await prisma.storedEmail.findFirst({
        where: { userId, source: "GMAIL_ADDON", gmailMessageId },
        select: {
          id: true,
          playbookRuns: {
            orderBy: { createdAt: "desc" },
            take: 5,
            select: {
              status: true,
              verdictAt: true,
              activeKey: true,
              engine: true,
            },
          },
          riskAssessments: {
            orderBy: { createdAt: "desc" },
            take: 1,
            select: {
              verdict: true,
              level: true,
              score: true,
              completenessLevel: true,
            },
          },
          reports: { take: 1, select: { id: true } },
          rawMessage: { select: { id: true } },
        },
      })
    : null;
  if (!email)
    return card(
      "MailShield Deep Check",
      ["This email has not been Deep Checked yet."],
      gmailMessageId
        ? [{ label: "Send and analyze", action: endpoint("start") }]
        : [],
      {
        replace: true,
      },
    );
  const state = deepCheckState(email.playbookRuns, email.reports.length > 0);
  const risk = email.riskAssessments[0];
  const engine = email.playbookRuns[0]?.engine;
  const lines = [`Status: ${DEEP_CHECK_STATE_TEXT[state.state]}.`];
  if (
    risk &&
    (state.state === "COMPLETE" ||
      state.state === "VERDICT_READY" ||
      state.state === "DOCS_INCOMPLETE")
  )
    lines.push(
      `Unified verdict: ${risk.verdict.replaceAll("_", " ").toLowerCase()} (risk ${risk.level.toLowerCase()}, severity ${risk.score}/100, completeness ${risk.completenessLevel.toLowerCase()}).`,
    );
  lines.push(
    engine === "AI_AGENT"
      ? "Investigated by the AI Playbook Agent."
      : "Investigated without AI (rule-based playbook), as disclosed when you started.",
  );
  if (!email.rawMessage)
    lines.push("This was a REDUCED Deep Check.", ...reducedLines());
  return card(
    "MailShield Deep Check",
    lines,
    [
      ...(state.state === "IN_PROGRESS" || state.state === "VERDICT_READY"
        ? [{ label: "Refresh", action: endpoint("status") }]
        : []),
      {
        label: "Open full report",
        openLink: `${appOrigin()}/emails/${email.id}`,
      },
    ],
    { replace: true },
  );
}
