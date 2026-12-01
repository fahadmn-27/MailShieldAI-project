import { timingSafeEqual } from "node:crypto";
import { prisma } from "@/lib/db";
import { processMailbox, renewWatch, safeCode } from "@/lib/gmail/monitor";
import { recoveryDue, watchNeedsRenewal } from "@/lib/gmail/monitor-core";
import { verifyGoogleOidc } from "@/lib/gmail/push-auth";
import { runBasicBatch } from "@/lib/basic/service";
import { syncPendingLabels } from "@/lib/gmail/labels";
import { runBasic } from "@/lib/tier-context";
import { cleanupExpiredEmails } from "@/lib/cleanup";
import {
  playbookEnabled,
  processDuePlaybookRuns,
} from "@/lib/playbook/orchestrator";
import {
  gmailDisabledResponse,
  gmailIntegrationEnabled,
} from "@/lib/gmail/integration-mode";

export const runtime = "nodejs";
export const maxDuration = 300;

/*
 * Scheduled maintenance (Cloud Scheduler, every 15 minutes):
 * watch renewal, recovery of missed pushes and expired history, Basic
 * Analysis retries, retention cleanup, and resumption of user-started
 * Playbook runs (each under its own Deep Check authorization).
 *
 * Authentication: either a Google-signed OIDC token from the configured
 * scheduler service account (preferred; no shared secret stored in Google
 * Cloud), or the shared MONITORING_CRON_SECRET bearer token.
 */

function sharedSecretMatches(header: string | null) {
  const secret = process.env.MONITORING_CRON_SECRET;
  if (!secret || secret.length < 32 || !header?.startsWith("Bearer "))
    return false;
  const received = Buffer.from(header.slice(7));
  const expected = Buffer.from(secret);
  return (
    received.length === expected.length && timingSafeEqual(received, expected)
  );
}

async function authorized(header: string | null) {
  if (sharedSecretMatches(header)) return true;
  const account = process.env.MONITORING_SCHEDULER_SERVICE_ACCOUNT || "";
  const audience = process.env.MONITORING_SCHEDULER_AUDIENCE || "";
  if (!account || !/^https:\/\//.test(audience)) return false;
  try {
    await verifyGoogleOidc(header, audience, account);
    return true;
  } catch {
    return false;
  }
}

const TIME_BUDGET_MS = 240_000;

export async function POST(request: Request) {
  // Phase 6.5: dormant unless explicitly re-activated (lib/gmail/integration-mode.ts).
  if (!gmailIntegrationEnabled()) return gmailDisabledResponse();
  if (!(await authorized(request.headers.get("authorization"))))
    return new Response(null, { status: 401 });
  const now = new Date();
  const startedAt = Date.now();
  const inBudget = () => Date.now() - startedAt < TIME_BUDGET_MS;
  // Retention runs on every maintenance tick as well as the daily cron, so
  // expired emails and encrypted content are removed promptly.
  let cleaned = { count: 0, rawMessages: 0 };
  try {
    cleaned = await cleanupExpiredEmails(now);
  } catch {
    console.error("Retention cleanup failed during maintenance");
  }
  const interval = Math.max(
    5,
    Math.min(1440, Number(process.env.MONITORING_RECOVERY_MINUTES || 15) || 15),
  );
  // Connections in backoff are skipped until their retry time; there is no
  // permanent stop (after repeated failures the backoff becomes 6 hours).
  const connections = await prisma.gmailConnection.findMany({
    where: {
      monitoringEnabled: true,
      status: "CONNECTED",
      OR: [{ retryAfter: null }, { retryAfter: { lte: now } }],
    },
    select: {
      userId: true,
      watchExpiresAt: true,
      watchRenewedAt: true,
      lastAutomaticSyncAt: true,
      continuationPageToken: true,
      pendingMessageIds: true,
    },
    orderBy: { lastAutomaticSyncAt: { sort: "asc", nulls: "first" } },
    take: 20,
  });
  let renewed = 0,
    synced = 0,
    analyzed = 0,
    failed = 0,
    skipped = 0;
  const errors: string[] = [];
  for (const connection of connections) {
    if (!inBudget()) {
      skipped++;
      continue;
    }
    if (
      watchNeedsRenewal(
        connection.watchExpiresAt,
        now,
        connection.watchRenewedAt,
      )
    ) {
      try {
        await renewWatch(connection.userId);
        renewed++;
      } catch (error) {
        failed++;
        errors.push(safeCode(error));
      }
    }
    if (
      recoveryDue(
        connection.lastAutomaticSyncAt,
        interval,
        Boolean(connection.continuationPageToken) ||
          (Array.isArray(connection.pendingMessageIds) &&
            connection.pendingMessageIds.length > 0),
        now,
      )
    ) {
      try {
        await processMailbox(connection.userId, "RECOVERY", {
          deadline: startedAt + TIME_BUDGET_MS,
        });
        synced++;
      } catch (error) {
        failed++;
        errors.push(safeCode(error));
      }
    }
    // Apply pending labels and retry failed ones (only with label consent).
    try {
      await runBasic(() =>
        syncPendingLabels(connection.userId, {
          deadline: startedAt + TIME_BUDGET_MS,
        }),
      );
    } catch (error) {
      failed++;
      errors.push(safeCode(error));
    }
    // Retry Basic Analysis for messages whose earlier attempt failed.
    try {
      analyzed += (
        await runBasic(() =>
          runBasicBatch(connection.userId, undefined, undefined, {
            deadline: startedAt + TIME_BUDGET_MS,
          }),
        )
      ).completed;
    } catch (error) {
      failed++;
      errors.push(safeCode(error));
    }
  }
  // Resume queued, retrying, and interrupted Playbook investigations with the
  // time left. Disabled unless PLAYBOOK_ENABLED is "true". Each run executes
  // only under its own valid Deep Check authorization.
  let playbookRuns: { runId: string; state: string }[] = [];
  if (playbookEnabled() && inBudget()) {
    try {
      playbookRuns = await processDuePlaybookRuns({
        limit: 10,
        deadline: startedAt + 285_000,
      });
    } catch {
      console.error("Playbook worker failed during maintenance");
    }
  }
  return Response.json({
    checked: connections.length,
    renewed,
    synced,
    basicAnalyzed: analyzed,
    failed,
    skippedForTime: skipped,
    errorCodes: [...new Set(errors)],
    playbookRunsAdvanced: playbookRuns.length,
    expiredEmailsDeleted: cleaned.count,
    expiredRawMessagesDeleted: cleaned.rawMessages,
  });
}
