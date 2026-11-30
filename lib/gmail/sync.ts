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
import { laterHistoryId } from "./sync-core";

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

/**
 * Fetches metadata for new message IDs and stores them. A message deleted
 * before it could be read (404) is skipped; any other error stops the batch
 * without advancing the checkpoint, so nothing is skipped by mistake. Stops
 * early at the deadline or if the mailbox is disconnected meanwhile.
 */
async function importIds(
  userId: string,
  connectionId: string,
  gmail: MetadataGmail,
  ids: string[],
  requireInbox: boolean,
  options: SyncOptions = {},
) {
  let imported = 0,
    duplicate = 0,
    deleted = 0,
    processed = 0;
  const emailIds: string[] = [];
  for (const id of ids) {
    if (options.deadline && Date.now() > options.deadline) break;
    const still = await prisma.gmailConnection.findUnique({
      where: { id: connectionId },
      select: { status: true },
    });
    if (still?.status !== "CONNECTED") throw new Error("GMAIL_NOT_CONNECTED");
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
      processed++;
      continue;
    }
    let message;
    try {
      ({ message } = await gmail.getMetadata(id));
    } catch (error) {
      if (classifyGmailError(error).code === "GMAIL_NOT_FOUND") {
        deleted++;
        processed++;
        continue;
      }
      throw error;
    }
    processed++;
    if (requireInbox && !message.labelIds.includes("INBOX")) continue;
    const stored = await persistMessage(userId, connectionId, message);
    emailIds.push(stored.id);
    imported++;
  }
  return { imported, duplicate, deleted, processed, emailIds };
}

export type SyncOptions = {
  /** Stop starting new work after this time (ms); unprocessed IDs stay pending. */
  deadline?: number;
};

type Locked = {
  connection: Awaited<ReturnType<typeof connectionFor>>;
  /** Writes sync state only while this worker still holds the lock. */
  commit: (
    data: Prisma.GmailConnectionUpdateManyMutationInput,
  ) => Promise<void>;
};

/**
 * One sync per mailbox at a time. The connection is re-read after the lock is
 * taken, so work never starts from a stale checkpoint, and every state write
 * is fenced by the lock token: a worker whose lock expired cannot overwrite
 * the checkpoint written by the next one.
 */
async function locked<T>(userId: string, work: (locked: Locked) => Promise<T>) {
  const initial = await connectionFor(userId);
  if (initial.status !== "CONNECTED") throw new Error("GMAIL_NOT_CONNECTED");
  const token = new Date(
    Date.now() + 5 * 60_000 + Math.floor(Math.random() * 1000),
  );
  const acquired = await prisma.gmailConnection.updateMany({
    where: {
      id: initial.id,
      userId,
      OR: [{ syncInProgress: false }, { syncLockUntil: { lt: new Date() } }],
      status: "CONNECTED",
    },
    data: {
      syncInProgress: true,
      syncLockUntil: token,
      lastErrorCode: null,
      lastErrorMessage: null,
    },
  });
  if (!acquired.count) throw new Error("SYNC_ALREADY_RUNNING");
  const connection = await connectionFor(userId);
  const commit = async (
    data: Prisma.GmailConnectionUpdateManyMutationInput,
  ) => {
    const written = await prisma.gmailConnection.updateMany({
      where: { id: connection.id, syncLockUntil: token, status: "CONNECTED" },
      data,
    });
    if (!written.count) throw new Error("SYNC_LOCK_LOST");
  };
  try {
    return await work({ connection, commit });
  } catch (error) {
    await recordSyncError(connection.id, error);
    throw error;
  } finally {
    await prisma.gmailConnection.updateMany({
      where: { id: connection.id, userId, syncLockUntil: token },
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
  return locked(userId, async ({ connection, commit }) => {
    const gmail = await metadataGmailFor(connection);
    const ids = uniqueMessageIds(
      await gmail.listMessageIds({ labelIds: ["INBOX"], maxResults: 20 }),
    );
    const result = await importIds(userId, connection.id, gmail, ids, false);
    await commit({
      lastSyncAt: new Date(),
      lastErrorCode: null,
      lastErrorMessage: null,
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

/** Pages checked when Gmail's history cursor has expired (up to 200 messages). */
const RECOVERY_PAGES = 4;

/**
 * Recovery after an expired history ID: re-lists recent inbox messages
 * (metadata only), newest first, until a whole page is already stored or
 * RECOVERY_PAGES pages have been read, then saves the mailbox's history ID,
 * read before listing, as the new checkpoint.
 */
async function recoverySync(
  userId: string,
  { connection, commit }: Locked,
  options: SyncOptions,
): Promise<SyncResult> {
  const gmail = await metadataGmailFor(connection);
  // Taken before listing, so mail arriving during recovery is still covered
  // by the next history sync.
  const profile = await gmail.getProfile();
  let pageToken: string | undefined;
  let imported = 0,
    duplicate = 0,
    pages = 0;
  const emailIds: string[] = [];
  do {
    const page = await gmail.listMessagePage({
      labelIds: ["INBOX"],
      maxResults: HISTORY_MESSAGE_LIMIT,
      pageToken,
    });
    const ids = uniqueMessageIds(page.ids);
    const result = await importIds(
      userId,
      connection.id,
      gmail,
      ids,
      false,
      options,
    );
    imported += result.imported;
    duplicate += result.duplicate;
    emailIds.push(...result.emailIds);
    pages++;
    if (result.processed < ids.length) break; // deadline reached
    if (ids.length && result.duplicate === ids.length) break; // caught up
    pageToken = page.nextPageToken ?? undefined;
  } while (pageToken && pages < RECOVERY_PAGES);
  await commit({
    historyId: laterHistoryId(profile.historyId, connection.historyId),
    pendingHistoryId: null,
    pendingMessageIds: [] as Prisma.InputJsonValue,
    continuationPageToken: null,
    lastSyncAt: new Date(),
    lastErrorCode: "HISTORY_RECOVERED",
    lastErrorMessage: `The Gmail history cursor expired. MailShield checked up to ${RECOVERY_PAGES * HISTORY_MESSAGE_LIMIT} recent inbox messages and set a new checkpoint. Older mail from the gap can be imported manually.`,
  });
  return { imported, duplicate, emailIds, hasMore: false, recovered: true };
}

export async function syncNewMail(
  userId: string,
  options: SyncOptions = {},
): Promise<SyncResult> {
  return locked(userId, async (lockedState) => {
    const { connection, commit } = lockedState;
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
          return recoverySync(userId, lockedState, options);
        throw error;
      }
      ids = addedMessageIds(response.history || []);
      pageToken = response.nextPageToken || null;
      pendingHistoryId = laterHistoryId(
        response.historyId || null,
        pendingHistoryId,
      );
    }
    const batch = ids.slice(0, HISTORY_MESSAGE_LIMIT);
    const { imported, duplicate, processed, emailIds } = await importIds(
      userId,
      connection.id,
      gmail,
      batch,
      true,
      options,
    );
    // Anything not processed (deadline) stays pending, in order.
    const remaining = [
      ...batch.slice(processed),
      ...ids.slice(HISTORY_MESSAGE_LIMIT),
    ];
    const hasMore = remaining.length > 0 || Boolean(pageToken);
    await commit(
      hasMore
        ? {
            pendingMessageIds: remaining as Prisma.InputJsonValue,
            continuationPageToken: pageToken,
            pendingHistoryId,
            lastSyncAt: new Date(),
            lastErrorCode: "SYNC_PARTIAL",
            lastErrorMessage:
              "More Gmail history remains; it is processed by the next sync.",
          }
        : {
            historyId: laterHistoryId(pendingHistoryId, connection.historyId),
            pendingMessageIds: [] as Prisma.InputJsonValue,
            continuationPageToken: null,
            pendingHistoryId: null,
            lastSyncAt: new Date(),
            lastErrorCode: null,
            lastErrorMessage: null,
          },
    );
    return { imported, duplicate, emailIds, hasMore, recovered: false };
  });
}
