import { timingSafeEqual } from "node:crypto";
import { prisma } from "@/lib/db";
import { processMailbox, renewWatch } from "@/lib/gmail/monitor";
import { recoveryDue, watchNeedsRenewal } from "@/lib/gmail/monitor-core";
import { cleanupExpiredEmails } from "@/lib/cleanup";
import {
  playbookEnabled,
  processDuePlaybookRuns,
} from "@/lib/playbook/orchestrator";

export const runtime = "nodejs";
export const maxDuration = 300;

function authorized(header: string | null) {
  const secret = process.env.MONITORING_CRON_SECRET;
  if (!secret || secret.length < 32 || !header?.startsWith("Bearer "))
    return false;
  const received = Buffer.from(header.slice(7));
  const expected = Buffer.from(secret);
  return (
    received.length === expected.length && timingSafeEqual(received, expected)
  );
}

export async function POST(request: Request) {
  if (!authorized(request.headers.get("authorization")))
    return new Response(null, { status: 401 });
  const now = new Date();
  const startedAt = Date.now();
  // Retention runs on every maintenance tick as well as the daily cron, so
  // expired emails and encrypted raw messages are removed promptly.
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
  const connections = await prisma.gmailConnection.findMany({
    where: {
      monitoringEnabled: true,
      status: "CONNECTED",
      OR: [{ retryAfter: null }, { retryAfter: { lte: now } }],
    },
    select: {
      userId: true,
      watchExpiresAt: true,
      lastAutomaticSyncAt: true,
      continuationPageToken: true,
      pendingMessageIds: true,
      retryCount: true,
    },
    take: 20,
  });
  let renewed = 0,
    synced = 0,
    failed = 0;
  for (const connection of connections) {
    if (connection.retryCount >= 5) continue;
    if (watchNeedsRenewal(connection.watchExpiresAt, now)) {
      try {
        await renewWatch(connection.userId);
        renewed++;
      } catch {
        failed++;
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
        await processMailbox(connection.userId, "RECOVERY");
        synced++;
      } catch {
        failed++;
      }
    }
  }
  // Resume queued, retrying, and interrupted Playbook investigations with the
  // time left in this invocation. Disabled unless PLAYBOOK_ENABLED is "true".
  let playbookRuns: { runId: string; state: string }[] = [];
  if (playbookEnabled()) {
    try {
      playbookRuns = await processDuePlaybookRuns({
        limit: 10,
        deadline: startedAt + 240_000,
      });
    } catch {
      console.error("Playbook worker failed during maintenance");
    }
  }
  return Response.json({
    playbookRunsAdvanced: playbookRuns.length,
    checked: connections.length,
    renewed,
    synced,
    failed,
    expiredEmailsDeleted: cleaned.count,
    expiredRawMessagesDeleted: cleaned.rawMessages,
  });
}
