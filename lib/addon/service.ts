import "server-only";
import { prisma } from "../db";
import { appOrigin } from "../server-env";
import { startDeepCheck } from "../deep-check/service";
import { drivePlaybookRun, playbookEnabled } from "../playbook/orchestrator";
import { createDeepCheckAuthorization } from "../deep-check/authorization";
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
  prepareAddonMessage,
  storePreparedAddonMessage,
  type Db,
  type PreparedAddonMessage,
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

/**
 * A start whose investigation does not exist after this long is treated as
 * failed (for example, the function was stopped), so the user can retry.
 */
export const START_GRACE_MS = 120_000;

type StartState =
  | { kind: "STARTED" }
  | { kind: "NEW" }
  | {
      kind: "STORED";
      emailId: string;
      mode: "RAW" | "PARSED";
      /** Add-on authorizations whose start failed; revoked before a retry. */
      stale: string[];
    };

/**
 * Whether a Deep Check of this email exists or is starting. "Started" means
 * an investigation exists, or an authorization was created less than
 * START_GRACE_MS ago and its start is still in flight.
 */
async function startState(
  db: Db,
  where: { userId: string } & (
    { source: "GMAIL_ADDON"; gmailMessageId: string } | { id: string }
  ),
): Promise<StartState> {
  const now = new Date();
  const email = await db.storedEmail.findFirst({
    where,
    select: {
      id: true,
      rawMessage: { select: { id: true } },
      playbookRuns: { select: { id: true }, take: 1 },
      deepCheckAuthorizations: {
        where: { revokedAt: null, expiresAt: { gt: now } },
        select: { id: true, createdAt: true, origin: true },
      },
    },
  });
  if (!email) return { kind: "NEW" };
  const live = email.deepCheckAuthorizations;
  if (
    email.playbookRuns.length ||
    // Without the Playbook, no run is ever created: keep the earlier rule.
    (!playbookEnabled() && live.length) ||
    live.some(
      (item) => now.getTime() - item.createdAt.getTime() < START_GRACE_MS,
    )
  )
    return { kind: "STARTED" };
  return {
    kind: "STORED",
    emailId: email.id,
    mode: email.rawMessage ? "RAW" : "PARSED",
    stale: live
      .filter((item) => item.origin === "GMAIL_ADDON")
      .map((item) => item.id),
  };
}

/**
 * Stores the email (if needed) and creates its one Deep Check authorization
 * under a transaction-scoped advisory lock on (user, Gmail message), so
 * simultaneous clicks create one stored email, one authorization and one
 * investigation. Only database work runs inside the transaction: the Gmail
 * fetch and parsing happen before it, the investigation after it.
 * Returns null when another click already started the Deep Check.
 */
async function claimStart(
  userId: string,
  gmailMessageId: string,
  prepared: PreparedAddonMessage | null,
) {
  const lockKey = `mailshield:addon-start:${userId}:${gmailMessageId}`;
  return prisma.$transaction(
    async (tx) => {
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtextextended(${lockKey}, 0))`;
      let state = await startState(tx, {
        userId,
        source: "GMAIL_ADDON",
        gmailMessageId,
      });
      if (state.kind === "NEW") {
        if (!prepared) throw new Error("ADDON_MESSAGE_UNAVAILABLE");
        const stored = await storePreparedAddonMessage(
          userId,
          gmailMessageId,
          prepared,
          tx,
        );
        // The same original message may already be stored (e.g. uploaded).
        state = stored.reused
          ? await startState(tx, { userId, id: stored.emailId })
          : { kind: "STORED", ...stored, stale: [] };
      }
      if (state.kind === "STARTED") return null;
      if (state.kind === "NEW") throw new Error("ADDON_MESSAGE_UNAVAILABLE");
      if (state.stale.length)
        await tx.deepCheckAuthorization.updateMany({
          where: { id: { in: state.stale }, revokedAt: null },
          data: { revokedAt: new Date() },
        });
      const authorization = await createDeepCheckAuthorization(
        userId,
        state.emailId,
        { allowUrlSubmission: false, allowFileUpload: false },
        "FULL",
        { origin: "GMAIL_ADDON", consentVersion: ADDON_CONSENT_VERSION },
        tx,
      );
      return {
        emailId: state.emailId,
        mode: state.mode,
        authorizationId: authorization.id,
      };
    },
    { maxWait: 10_000, timeout: 15_000 },
  );
}

/** Revokes an authorization whose start failed before its investigation existed. */
async function releaseFailedStart(authorizationId: string) {
  const run = await prisma.playbookRun.findUnique({
    where: { deepCheckAuthorizationId: authorizationId },
    select: { id: true },
  });
  if (!run)
    await prisma.deepCheckAuthorization.updateMany({
      where: { id: authorizationId, revokedAt: null },
      data: { revokedAt: new Date() },
    });
}

/** "Send and analyze": one click, one explicit Deep Check of the opened email. */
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
  // Sent before: no Gmail fetch; show the existing Deep Check.
  const before = await startState(prisma, {
    userId,
    source: "GMAIL_ADDON",
    gmailMessageId,
  });
  if (before.kind === "STARTED") return handleStatus(event, user);
  let prepared: PreparedAddonMessage | null = null;
  if (before.kind === "NEW") {
    let fetched;
    try {
      fetched = await fetchOpenedMessage(event);
    } catch (error) {
      // Google shows its permission prompt for the add-on's own scopes.
      if (error instanceof Error && error.message === "ADDON_SCOPE_MISSING")
        return requestScopes(ADDON_REQUIRED_SCOPES, "start-gmail-denied");
      throw error;
    }
    prepared = await prepareAddonMessage(userId, fetched);
  }
  const claimed = await claimStart(userId, gmailMessageId, prepared);
  // Another click started this Deep Check first.
  if (!claimed) return handleStatus(event, user);
  background(async () => {
    let driving: Promise<unknown> | null = null;
    await startDeepCheck(userId, claimed.emailId, {
      allowUrlSubmission: false,
      allowFileUpload: false,
      behavioral: true,
      playbook: true,
      origin: "GMAIL_ADDON",
      consentVersion: ADDON_CONSENT_VERSION,
      authorizationId: claimed.authorizationId,
      onPlaybookStarted: (runId) => {
        driving = drivePlaybookRun(runId, Date.now() + 285_000).catch(() =>
          console.error("Add-on Deep Check could not be advanced", { runId }),
        );
      },
    }).catch(async (error) => {
      console.error("Add-on Deep Check could not start", {
        code:
          error instanceof Error && /^[A-Z0-9_]{1,60}$/.test(error.message)
            ? error.message
            : "INTERNAL",
      });
      // A start that failed before its investigation existed must not block
      // a retry: the next click starts again.
      await releaseFailedStart(claimed.authorizationId).catch(() => null);
    });
    if (driving) await driving;
  });
  const stored = claimed;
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
      // Starting, or a start that failed: refresh, or send it again.
      ...(state.state === "NONE"
        ? [
            { label: "Refresh", action: endpoint("status") },
            { label: "Send and analyze", action: endpoint("start") },
          ]
        : []),
      {
        label: "Open full report",
        openLink: `${appOrigin()}/emails/${email.id}`,
      },
    ],
    { replace: true },
  );
}
