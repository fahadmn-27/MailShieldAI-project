import "server-only";
import { prisma } from "../db";
import { basicBacklog, runBasicBatch } from "../basic/service";
import { runBasic } from "../tier-context";
import { metadataGmailFor } from "./metadata-client";
import {
  classifyGmailError,
  monitoringHealth,
  notificationDisposition,
  pushTooOld,
  retryDelayMs,
} from "./monitor-core";
import { syncNewMail } from "./sync";
import { syncPendingLabels } from "./labels";
import { GMAIL_SCOPE, GMAIL_MODIFY_SCOPE } from "./oauth";

/** A safe error code: never the error's text, which could echo request data. */
export function safeCode(error: unknown) {
  const classified = classifyGmailError(error).code;
  if (classified && classified !== "GMAIL_NOT_FOUND") return classified;
  const message = error instanceof Error ? error.message : "";
  return /^[A-Z_]{3,60}$/.test(message)
    ? message
    : "MONITORING_OPERATION_FAILED";
}

/**
 * Records a monitoring failure with backoff. An expired or revoked token
 * turns monitoring off and asks the user to reconnect; nothing retries it.
 */
async function recordMonitoringFailure(
  connection: { id: string; retryCount: number },
  error: unknown,
) {
  const code = safeCode(error);
  const { retryAfterMs } = classifyGmailError(error);
  const auth = code === "GMAIL_AUTH";
  await prisma.gmailConnection.update({
    where: { id: connection.id },
    data: {
      monitoringError: code,
      ...(auth
        ? {
            status: "RECONNECT_REQUIRED" as const,
            monitoringEnabled: false,
            watchExpiresAt: null,
            retryAfter: null,
          }
        : {
            retryCount: { increment: 1 },
            retryAfter: new Date(
              Date.now() + retryDelayMs(connection.retryCount, retryAfterMs),
            ),
          }),
    },
  });
  return code;
}

export function monitoringConfig() {
  const topic = process.env.GMAIL_PUBSUB_TOPIC || "";
  const subscription = process.env.GMAIL_PUBSUB_SUBSCRIPTION || "";
  const audience = process.env.GMAIL_PUBSUB_AUDIENCE || "";
  const serviceAccount = process.env.GMAIL_PUBSUB_SERVICE_ACCOUNT || "";
  const endpoint = process.env.GMAIL_PUBSUB_ENDPOINT || "";
  const configured =
    /^projects\/[^/]+\/topics\/[^/]+$/.test(topic) &&
    /^projects\/[^/]+\/subscriptions\/[^/]+$/.test(subscription) &&
    /^https:\/\//.test(endpoint) &&
    audience === endpoint &&
    /^[^\s@]+@[^\s@]+$/.test(serviceAccount);
  return {
    topic,
    subscription,
    audience,
    serviceAccount,
    endpoint,
    configured,
  };
}

export function renewWatch(userId: string, enable = false) {
  return runBasic(() => renewWatchBasic(userId, enable));
}

async function renewWatchBasic(userId: string, enable: boolean) {
  const connection = await prisma.gmailConnection.findUnique({
    where: { userId },
  });
  if (!connection || connection.status !== "CONNECTED")
    throw new Error("GMAIL_NOT_CONNECTED");
  if (!enable && !connection.monitoringEnabled)
    throw new Error("MONITORING_DISABLED");
  if (
    !connection.grantedScopes
      .split(/\s+/)
      .some((scope) => scope === GMAIL_SCOPE || scope === GMAIL_MODIFY_SCOPE)
  )
    throw new Error("GMAIL_SCOPE_NOT_GRANTED");
  const config = monitoringConfig();
  if (!config.configured) throw new Error("PUBSUB_NOT_CONFIGURED");
  const now = new Date();
  const acquired = await prisma.gmailConnection.updateMany({
    where: {
      id: connection.id,
      OR: [{ watchLockUntil: null }, { watchLockUntil: { lt: now } }],
    },
    data: { watchLockUntil: new Date(now.getTime() + 2 * 60_000) },
  });
  if (!acquired.count) throw new Error("WATCH_ALREADY_RUNNING");
  try {
    const gmail = await metadataGmailFor(connection);
    const response = await gmail.watch(config.topic);
    if (!response.historyId || !response.expiration)
      throw new Error("WATCH_INVALID_RESPONSE");
    await prisma.gmailConnection.update({
      where: { id: connection.id },
      data: {
        monitoringEnabled: true,
        watchExpiresAt: new Date(Number(response.expiration)),
        watchRenewedAt: new Date(),
        historyId: connection.historyId || response.historyId,
        monitoringError: null,
        retryCount: 0,
        retryAfter: null,
      },
    });
  } catch (error) {
    await recordMonitoringFailure(connection, error);
    throw error;
  } finally {
    await prisma.gmailConnection.update({
      where: { id: connection.id },
      data: { watchLockUntil: null },
    });
  }
}

export async function disableMonitoring(userId: string) {
  const connection = await prisma.gmailConnection.findUnique({
    where: { userId },
  });
  if (!connection) throw new Error("GMAIL_NOT_CONNECTED");
  let error: string | null = null;
  if (connection.status === "CONNECTED" && connection.monitoringEnabled) {
    try {
      const gmail = await metadataGmailFor(connection);
      await gmail.stop();
    } catch {
      error =
        "Gmail stop could not be confirmed; the local watch is disabled and notifications will be ignored.";
    }
  }
  await prisma.gmailConnection.update({
    where: { id: connection.id },
    data: {
      monitoringEnabled: false,
      watchExpiresAt: null,
      monitoringError: error,
    },
  });
}

/**
 * Automatic mailbox processing: metadata-only sync, then Basic Analysis of
 * the new messages. Runs as BASIC, so no content fetch, content read, or AI
 * call can happen inside it.
 */
export function processMailbox(
  userId: string,
  source: "PUSH" | "RECOVERY" | "MANUAL",
  options: { deadline?: number } = {},
) {
  return runBasic(() => processMailboxBasic(userId, source, options));
}

async function processMailboxBasic(
  userId: string,
  source: "PUSH" | "RECOVERY" | "MANUAL",
  options: { deadline?: number },
) {
  const connection = await prisma.gmailConnection.findUniqueOrThrow({
    where: { userId },
  });
  const run = await prisma.gmailSyncRun.create({
    data: { connectionId: connection.id, source, status: "STARTED" },
  });
  try {
    const result = await syncNewMail(userId, options);
    // Emails not analyzed before the deadline stay in the backlog.
    const analysis = result.emailIds.length
      ? await runBasicBatch(userId, result.emailIds, undefined, options)
      : { completed: 0, failed: 0 };
    // Labels are applied automatically when the user has opted in.
    await syncPendingLabels(userId, options);
    await prisma.gmailSyncRun.update({
      where: { id: run.id },
      data: {
        status: result.hasMore
          ? "PARTIAL"
          : analysis.failed
            ? "ANALYSIS_FAILED"
            : "COMPLETED",
        imported: result.imported,
        duplicate: result.duplicate,
        finishedAt: new Date(),
      },
    });
    if (source !== "MANUAL")
      await prisma.gmailConnection.update({
        where: { id: connection.id },
        data: {
          lastAutomaticSyncAt: new Date(),
          monitoringError: result.hasMore
            ? "More Gmail history is queued for the next recovery run."
            : null,
          retryCount: 0,
          retryAfter: null,
        },
      });
    return result;
  } catch (error) {
    const code = safeCode(error);
    await prisma.gmailSyncRun.update({
      where: { id: run.id },
      data: {
        status: code === "SYNC_ALREADY_RUNNING" ? "DEFERRED" : "FAILED",
        errorCode: code,
        finishedAt: new Date(),
      },
    });
    if (code !== "SYNC_ALREADY_RUNNING")
      await recordMonitoringFailure(connection, error);
    throw error;
  }
}

/**
 * Handles one verified Pub/Sub push. Every outcome except a transient
 * failure is acknowledged: the saved history checkpoint, not the push, is
 * what guarantees no message is missed, so a deferred or dropped push is
 * caught up by the next sync or recovery run.
 */
export function processNotification(
  pubsubId: string,
  mailbox: string,
  historyId: string,
  publishTime?: string,
) {
  return runBasic(() =>
    processNotificationBasic(pubsubId, mailbox, historyId, publishTime),
  );
}

async function processNotificationBasic(
  pubsubId: string,
  mailbox: string,
  historyId: string,
  publishTime?: string,
) {
  const connection = await prisma.gmailConnection.findFirst({
    where: {
      mailboxEmail: { equals: mailbox, mode: "insensitive" },
    },
  });
  if (!connection) return "UNKNOWN_MAILBOX";
  if (connection.status !== "CONNECTED" || !connection.monitoringEnabled)
    return "IGNORED";
  const receipt = await prisma.gmailPushNotification.upsert({
    where: { pubsubId },
    create: { connectionId: connection.id, pubsubId, historyId },
    update: {},
  });
  await prisma.gmailConnection.update({
    where: { id: connection.id },
    data: { lastNotificationAt: new Date() },
  });
  const disposition = notificationDisposition(
    receipt.status,
    receipt.attempts,
    historyId,
    connection.historyId,
    Boolean(connection.continuationPageToken) ||
      (Array.isArray(connection.pendingMessageIds) &&
        connection.pendingMessageIds.length > 0),
  );
  if (disposition === "DUPLICATE") return "DUPLICATE";
  // A replayed or very old push is acknowledged; recovery covers its period.
  if (pushTooOld(publishTime)) {
    await prisma.gmailPushNotification.update({
      where: { id: receipt.id },
      data: { status: "STALE", processedAt: new Date() },
    });
    return "STALE";
  }
  // While backing off after a failure (for example a Gmail rate limit), the
  // push is acknowledged without calling Gmail; the next run after the
  // backoff reads everything from the saved checkpoint.
  if (connection.retryAfter && connection.retryAfter > new Date()) {
    await prisma.gmailPushNotification.update({
      where: { id: receipt.id },
      data: { status: "DEFERRED", lastError: "BACKING_OFF" },
    });
    return "DEFERRED";
  }
  if (disposition === "RETRY_EXHAUSTED") {
    await prisma.gmailPushNotification.update({
      where: { id: receipt.id },
      data: { status: "RETRY_EXHAUSTED" },
    });
    return "RETRY_EXHAUSTED";
  }
  if (disposition === "OLD") {
    await prisma.gmailPushNotification.update({
      where: { id: receipt.id },
      data: { status: "COMPLETED", processedAt: new Date() },
    });
    return "OLD";
  }
  try {
    await prisma.gmailPushNotification.update({
      where: { id: receipt.id },
      data: { attempts: { increment: 1 }, status: "PROCESSING" },
    });
    const result = await processMailbox(connection.userId, "PUSH", {
      deadline: Date.now() + 240_000,
    });
    await prisma.gmailPushNotification.update({
      where: { id: receipt.id },
      data: {
        status: result.hasMore ? "PARTIAL" : "COMPLETED",
        processedAt: new Date(),
        lastError: null,
      },
    });
    return result.hasMore ? "PARTIAL" : "COMPLETED";
  } catch (error) {
    const code = safeCode(error);
    await prisma.gmailPushNotification.update({
      where: { id: receipt.id },
      data: {
        status: code === "SYNC_ALREADY_RUNNING" ? "RECEIVED" : "FAILED",
        lastError: code,
        attempts:
          code === "SYNC_ALREADY_RUNNING" ? { decrement: 1 } : undefined,
      },
    });
    throw error;
  }
}

/** Monitoring health, backlog, and recent failures for one user (owner-only callers). */
export async function monitoringStatusFor(userId: string) {
  const connection = await prisma.gmailConnection.findUnique({
    where: { userId },
  });
  const backlog = connection ? await basicBacklog(userId) : 0;
  const recoveryMinutes = Math.max(
    5,
    Math.min(1440, Number(process.env.MONITORING_RECOVERY_MINUTES || 15) || 15),
  );
  return {
    health: monitoringHealth(connection, {
      pubsubConfigured: monitoringConfig().configured,
      recoveryMinutes,
      backlog,
    }),
    backlog,
    retryCount: connection?.retryCount ?? 0,
    retryAfter: connection?.retryAfter?.toISOString() ?? null,
    lastError: connection?.monitoringError ?? null,
  };
}
