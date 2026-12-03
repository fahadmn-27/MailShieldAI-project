import "server-only";
import { Prisma } from "../generated/prisma/client";
import { prisma } from "../db";
import { assertDeepCheck } from "../tier-context";
import { fetchFullMessage } from "../gmail/content-client";
import { assertGmailIntegrationEnabled } from "../gmail/integration-mode";
import { AI_NOT_APPROVED_FOR_GMAIL, aiApprovedForSource } from "../ai-gate";
import { selectedAnalysisProvider } from "../analysis/provider-config";
import {
  readEmailContentForDeepCheck,
  storeEmailContent,
} from "../email-content";
import { analysisProviderConfigured } from "../analysis/provider-config";
import { analyzeStoredEmail } from "../analysis/analyze";
import { playbookEnabled, startPlaybookRun } from "../playbook/orchestrator";
import { computeRiskAssessment } from "../risk/service";
import { createDeepCheckAuthorization, withDeepCheck } from "./authorization";

/*
 * Deep Check: the user-initiated full investigation of one email. Nothing
 * here is reachable from automatic work. It creates the authorization, then
 * inside it fetches the content (if not stored yet), starts the Playbook,
 * runs the Behavioral AI while the Playbook proceeds, and updates the Risk
 * Engine assessment.
 */

export type DeepCheckOptions = {
  allowUrlSubmission: boolean;
  allowFileUpload: boolean;
  /** Run the Behavioral AI (needs the user's AI consent and a configured provider). */
  behavioral: boolean;
  /** Start the AI Playbook Agent (needs PLAYBOOK_ENABLED). */
  playbook: boolean;
  /** Called as soon as the Playbook run exists, so it can start immediately. */
  onPlaybookStarted?: (runId: string) => void;
  /** Phase 6.5: where the consent was given and which text the user saw. */
  origin?: "WEB" | "GMAIL_ADDON";
  consentVersion?: string;
  /**
   * Phase 6.5: an authorization the caller already created for this email
   * (the Gmail Add-on creates it under its per-message lock). It is
   * re-validated by withDeepCheck like any other.
   */
  authorizationId?: string;
};

/** Makes the email's content available for this Deep Check. */
export async function ensureEmailContent(userId: string, emailId: string) {
  assertDeepCheck(userId, emailId, "ensureEmailContent");
  const email = await prisma.storedEmail.findFirst({
    where: { id: emailId, userId, expiresAt: { gt: new Date() } },
    select: {
      id: true,
      source: true,
      gmailMessageId: true,
      gmailConnection: true,
      plainTextBody: true,
      expiresAt: true,
      content: { select: { id: true } },
      _count: { select: { attachments: true } },
    },
  });
  if (!email) throw new Error("EMAIL_NOT_FOUND");
  if (email.content || email.plainTextBody !== null) return "STORED" as const;
  if (email.source !== "GMAIL" || !email.gmailMessageId)
    return "UNAVAILABLE" as const;
  // Phase 6.5: website Gmail Deep Check is replaced by the Gmail Add-on.
  assertGmailIntegrationEnabled();
  const connection = email.gmailConnection;
  if (
    !connection ||
    connection.userId !== userId ||
    connection.status !== "CONNECTED"
  )
    throw new Error("GMAIL_NOT_CONNECTED");
  const parsed = await fetchFullMessage(connection, {
    userId,
    emailId,
    gmailMessageId: email.gmailMessageId,
  });
  await storeEmailContent(
    userId,
    emailId,
    {
      plainTextBody: parsed.plainTextBody,
      extractedLinks: parsed.extractedLinks,
    },
    "GMAIL",
    email.expiresAt,
  );
  await prisma.storedEmail.update({
    where: { id: emailId },
    data: {
      // The full header list (for header analysis) and attachment metadata
      // and hashes, now that the user asked for a full investigation.
      rawHeaders: parsed.rawHeaders as Prisma.InputJsonValue,
      contentTruncated: parsed.contentTruncated,
      parseNote: parsed.parseNote,
      ...(email._count.attachments === 0 && parsed.attachments.length
        ? { attachments: { create: parsed.attachments } }
        : {}),
    },
  });
  return "FETCHED" as const;
}

export async function startDeepCheck(
  userId: string,
  emailId: string,
  options: DeepCheckOptions,
) {
  // The Gmail Add-on creates the authorization under its per-message lock.
  const authorization = options.authorizationId
    ? { id: options.authorizationId }
    : await createDeepCheckAuthorization(
        userId,
        emailId,
        {
          allowUrlSubmission: options.allowUrlSubmission,
          allowFileUpload: options.allowFileUpload,
        },
        options.behavioral && options.playbook
          ? "FULL"
          : options.playbook
            ? "PLAYBOOK_ONLY"
            : "BEHAVIORAL_ONLY",
        { origin: options.origin, consentVersion: options.consentVersion },
      );
  return withDeepCheck(authorization.id, { userId, emailId }, async () => {
    const content = await ensureEmailContent(userId, emailId);
    // Phase 6.4: the Playbook investigation starts before the Behavioral AI,
    // so the two independent engines run concurrently (the caller drives the
    // run as soon as it exists). Both use the same authorization and consent.
    let playbookRunId: string | null = null;
    if (options.playbook && playbookEnabled()) {
      const { run } = await startPlaybookRun(
        userId,
        emailId,
        "USER",
        undefined,
        {
          authorizationId: authorization.id,
        },
      );
      playbookRunId = run.id;
      options.onPlaybookStarted?.(run.id);
    }
    let behavioral: "COMPLETED" | "SKIPPED_NO_CONSENT" | "SKIPPED" | "FAILED" =
      "SKIPPED";
    let behavioralError: string | null = null;
    if (options.behavioral && content !== "UNAVAILABLE") {
      const user = await prisma.user.findUnique({
        where: { id: userId },
        select: { analysisEnabled: true },
      });
      const source = await prisma.storedEmail.findUnique({
        where: { id: emailId },
        select: { source: true },
      });
      if (!user?.analysisEnabled || !analysisProviderConfigured())
        behavioral = "SKIPPED_NO_CONSENT";
      // Phase 6.5: Gmail Add-on content goes only to approved AI providers.
      else if (
        !aiApprovedForSource(source?.source, selectedAnalysisProvider())
      ) {
        behavioral = "SKIPPED";
        behavioralError = AI_NOT_APPROVED_FOR_GMAIL;
      } else
        try {
          const existing = await prisma.analysisReport.count({
            where: { storedEmailId: emailId, userId },
          });
          await analyzeStoredEmail(userId, emailId, {
            reanalyze: existing > 0,
          });
          behavioral = "COMPLETED";
        } catch (error) {
          behavioral = "FAILED";
          behavioralError =
            error instanceof Error && /^[A-Z_]{3,60}$/.test(error.message)
              ? error.message
              : "ANALYSIS_FAILED";
        }
    }
    // The assessment is recomputed when the Playbook finishes, too.
    await computeRiskAssessment(
      userId,
      emailId,
      await readEmailContentForDeepCheck(userId, emailId),
    ).catch(() => null);
    return {
      authorizationId: authorization.id,
      content,
      behavioral,
      behavioralError,
      playbookRunId,
    };
  });
}
