import "server-only";
import { Prisma } from "../generated/prisma/client";
import { prisma } from "../db";
import { assertOwner } from "../authorization";
import { metadataGmailFor } from "./metadata-client";
import {
  parseMetadataMessage,
  type MetadataGmail,
  type MetadataMessage,
} from "./metadata-core";
import { uniqueMessageIds } from "./sync-core";
import { addedMessageIds, classifyGmailError } from "./monitor-core";
export { cursorAfterPage, uniqueMessageIds } from "./sync-core";

const RETENTION_DAYS = 30;
const HISTORY_MESSAGE_LIMIT = 50;
export type SyncResult = {
  imported: number;
  /** IDs of emails stored by this sync, for Basic Analysis. */
  emailIds: string[];
  duplicate: number;
  hasMore: boolean;
  recovered: boolean;
};

export function expiresAt(importedAt = new Date()) {
  return new Date(importedAt.getTime() + RETENTION_DAYS * 24 * 60 * 60 * 1000);
}

async function connectionFor(userId: string) {
  const connection = await prisma.gmailConnection.findUnique({
    where: { userId },
  });
  if (!connection) throw new Error("GMAIL_NOT_CONNECTED");
  assertOwner(connection.userId, userId);
  return connection;
}
/*
 * Automatic sync is metadata-only: it stores sender, recipients, subject,
 * dates, and selected headers. Bodies, snippets, links, and attachments are
 * never fetched here; a user-initiated Deep Check fetches them later.
 */
async function persistMessage(
  userId: string,
  connectionId: string,
  message: MetadataMessage,
) {
  let parsed: ReturnType<typeof parseMetadataMessage>;
  try {
    parsed = parseMetadataMessage(message);
  } catch {
    throw new Error("EMAIL_PARSE_FAILED");
  }

  try {
    const result = await prisma.storedEmail.upsert({
      where: {
        gmailConnectionId_gmailMessageId: {
          gmailConnectionId: connectionId,
          gmailMessageId: parsed.gmailMessageId,
        },
      },
      update: {},
      create: {
        userId,
        gmailConnectionId: connectionId,
        gmailMessageId: parsed.gmailMessageId,
        gmailThreadId: parsed.gmailThreadId,
        sender: parsed.sender,
        replyTo: parsed.replyTo,
        recipients: parsed.recipients as Prisma.InputJsonValue,
        subject: parsed.subject,
        receivedAt: parsed.receivedAt,
        plainTextBody: null,
        extractedLinks: [] as Prisma.InputJsonValue,
        selectedHeaders: parsed.selectedHeaders,
        rawHeaders: parsed.rawHeaders as Prisma.InputJsonValue,
        contentTruncated: false,
        parseNote: parsed.attachmentLikely
          ? "An attachment is likely (multipart/mixed); it is not inspected until a Deep Check."
          : null,
        processingStatus: "NOT_ANALYZED",
        expiresAt: expiresAt(),
      },
      select: { id: true, importedAt: true },
    });
    return result;
  } catch {
    throw new Error("DATABASE_WRITE_FAILED");
  }
}

/** Fetches metadata for new message IDs and stores them. Returns the stored email IDs. */
async function importIds(
  userId: string,
  connectionId: string,
  gmail: MetadataGmail,
  ids: string[],
  requireInbox: boolean,
) {
  let imported = 0,
    duplicate = 0;
  const emailIds: string[] = [];
  for (const id of ids) {
    const existed = await prisma.storedEmail.findUnique({
      where: {
        gmailConnectionId_gmailMessageId: {
          gmailConnectionId: connectionId,
          gmailMessageId: id,
        },
      },
      select: { id: true },
    });
    if (existed) {
      duplicate++;
      continue;
    }
    const { message } = await gmail.getMetadata(id);
    if (requireInbox && !message.labelIds.includes("INBOX")) continue;
    const stored = await persistMessage(userId, connectionId, message);
    emailIds.push(stored.id);
    imported++;
  }
  return { imported, duplicate, emailIds };
}

async function locked<T>(
  userId: string,
  work: (connection: Awaited<ReturnType<typeof connectionFor>>) => Promise<T>,
) {
  const connection = await connectionFor(userId);
  if (connection.status !== "CONNECTED") throw new Error("GMAIL_NOT_CONNECTED");
  const acquired = await prisma.gmailConnection.updateMany({
    where: {
      id: connection.id,
      userId,
      OR: [{ syncInProgress: false }, { syncLockUntil: { lt: new Date() } }],
      status: "CONNECTED",
    },
    data: {
      syncInProgress: true,
      syncLockUntil: new Date(Date.now() + 5 * 60_000),
      lastErrorCode: null,
      lastErrorMessage: null,
    },
  });
  if (!acquired.count) throw new Error("SYNC_ALREADY_RUNNING");
  try {
    return await work(connection);
  } catch (error) {
    await recordSyncError(connection.id, error);
    throw error;
  } finally {
    await prisma.gmailConnection.updateMany({
      where: { id: connection.id, userId },
      data: { syncInProgress: false, syncLockUntil: null },
    });
  }
}
async function recordSyncError(id: string, error: unknown) {
  const { code: gmail } = classifyGmailError(error);
  const code = error instanceof Error ? error.message : "";
  const reconnect = gmail === "GMAIL_AUTH";
  const permission = gmail === "GMAIL_PERMISSION";
  const rate = gmail === "GMAIL_RATE_LIMIT";
  const parsing = code === "EMAIL_PARSE_FAILED";
  const database = code === "DATABASE_WRITE_FAILED";
  await prisma.gmailConnection
    .update({
      where: { id },
      data: {
        // An expired or revoked token also stops monitoring until the user
        // reconnects; nothing keeps retrying with it.
        ...(reconnect
          ? {
              status: "RECONNECT_REQUIRED" as const,
              monitoringEnabled: false,
              watchExpiresAt: null,
            }
          : {}),
        lastErrorCode: reconnect
          ? "GMAIL_AUTH"
          : permission
            ? "GMAIL_PERMISSION"
            : rate
              ? "GMAIL_RATE_LIMIT"
              : parsing
                ? "EMAIL_PARSE_FAILED"
                : database
                  ? "DATABASE_WRITE_FAILED"
                  : "SYNC_FAILED",
        lastErrorMessage: reconnect
          ? "Gmail access expired or was revoked. Reconnect Gmail."
          : permission
            ? "Google denied the required Gmail permission. Reconnect Gmail and approve access."
            : rate
              ? "Google temporarily rate-limited this mailbox. MailShield retries automatically."
              : parsing
                ? "A Gmail message could not be read. No sync checkpoint was advanced; retry is safe."
                : database
                  ? "An email could not be saved. No sync checkpoint was advanced; retry is safe."
                  : "Synchronization did not finish. The saved checkpoint was not advanced.",
      },
    })
    .catch(() => {});
}

export async function importLatest20(userId: string): Promise<SyncResult> {
  return locked(userId, async (connection) => {
    const gmail = await metadataGmailFor(connection);
    const ids = uniqueMessageIds(
      await gmail.listMessageIds({ labelIds: ["INBOX"], maxResults: 20 }),
    );
    const result = await importIds(userId, connection.id, gmail, ids, false);
    await prisma.gmailConnection.update({
      where: { id: connection.id },
      data: {
        lastSyncAt: new Date(),
        lastErrorCode: null,
        lastErrorMessage: null,
      },
    });
    return {
      imported: result.imported,
      duplicate: result.duplicate,
      emailIds: result.emailIds,
      hasMore: false,
      recovered: false,
    };
  });
}

async function recoverySync(
  userId: string,
  connection: Awaited<ReturnType<typeof connectionFor>>,
): Promise<SyncResult> {
  const gmail = await metadataGmailFor(connection);
  const ids = uniqueMessageIds(
    await gmail.listMessageIds({
      labelIds: ["INBOX"],
      maxResults: HISTORY_MESSAGE_LIMIT,
    }),
  );
  const result = await importIds(userId, connection.id, gmail, ids, false);
  const profile = await gmail.getProfile();
  await prisma.gmailConnection.update({
    where: { id: connection.id },
    data: {
      historyId: profile.historyId || connection.historyId,
      pendingHistoryId: null,
      pendingMessageIds: [] as Prisma.InputJsonValue,
      continuationPageToken: null,
      lastSyncAt: new Date(),
      lastErrorCode: "HISTORY_RECOVERED",
      lastErrorMessage: `The Gmail history cursor expired. MailShield checked the latest ${HISTORY_MESSAGE_LIMIT} inbox messages and re-established the baseline.`,
    },
  });
  return {
    imported: result.imported,
    duplicate: result.duplicate,
    emailIds: result.emailIds,
    hasMore: false,
    recovered: true,
  };
}

export async function syncNewMail(userId: string): Promise<SyncResult> {
  return locked(userId, async (connection) => {
    if (!connection.historyId) throw new Error("SYNC_BASELINE_MISSING");
    const gmail = await metadataGmailFor(connection);
    let ids = Array.isArray(connection.pendingMessageIds)
      ? connection.pendingMessageIds.filter(
          (id): id is string => typeof id === "string",
        )
      : [];
    let pageToken = connection.continuationPageToken;
    let pendingHistoryId = connection.pendingHistoryId;
    if (!ids.length) {
      let response;
      try {
        response = await gmail.historyAdded({
          startHistoryId: connection.historyId,
          pageToken: pageToken || undefined,
          labelId: "INBOX",
        });
      } catch (error) {
        if (classifyGmailError(error).code === "GMAIL_NOT_FOUND")
          return recoverySync(userId, connection);
        throw error;
      }
      ids = addedMessageIds(response.history || []);
      pageToken = response.nextPageToken || null;
      pendingHistoryId = response.historyId || pendingHistoryId;
    }
    const batch = ids.slice(0, HISTORY_MESSAGE_LIMIT);
    const remaining = ids.slice(HISTORY_MESSAGE_LIMIT);
    const { imported, duplicate, emailIds } = await importIds(
      userId,
      connection.id,
      gmail,
      batch,
      true,
    );
    const hasMore = remaining.length > 0 || Boolean(pageToken);
    const data = hasMore
      ? {
          pendingMessageIds: remaining as Prisma.InputJsonValue,
          continuationPageToken: pageToken,
          pendingHistoryId,
          lastSyncAt: new Date(),
          lastErrorCode: "SYNC_PARTIAL",
          lastErrorMessage:
            "More Gmail history remains. Choose Continue sync to process the next bounded batch.",
        }
      : {
          historyId: pendingHistoryId || connection.historyId,
          pendingMessageIds: [] as Prisma.InputJsonValue,
          continuationPageToken: null,
          pendingHistoryId: null,
          lastSyncAt: new Date(),
          lastErrorCode: null,
          lastErrorMessage: null,
        };
    await prisma.gmailConnection.update({ where: { id: connection.id }, data });
    return { imported, duplicate, emailIds, hasMore, recovered: false };
  });
}
