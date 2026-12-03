import "server-only";
import type { gmail_v1 } from "googleapis";
import { Prisma } from "../generated/prisma/client";
import { prisma } from "../db";
import { expiresAt } from "../gmail/sync";
import { parseEml, EML_FILE_SIZE_LIMIT } from "../eml-core";
import { parseGmailMessage } from "../gmail/parser";
import { encryptRawUpload } from "../raw-message";
import { storeUploadedEmailContent } from "../email-content";
import type { AddonEvent } from "./verify";
import { logGmailRequest } from "./diagnostics";

/*
 * Phase 6.5: the add-on's single fetch of the opened email, inside the
 * user's consent click, with the user's token plus the per-message token.
 * Both tokens are used only here, in memory, and are never stored, logged,
 * or passed on. Preferred: the raw RFC 822 message (full headers, body, and
 * attachments, enabling independent SPF/DKIM/DMARC verification). Fallback:
 * Gmail's parsed form, a REDUCED Deep Check whose gaps the report discloses.
 */

const GMAIL = "https://gmail.googleapis.com/gmail/v1/users/me/messages/";
const REQUEST_TIMEOUT_MS = 10_000;
/** Time for the whole fetch inside the click (Google allows 30 s per card). */
export const FETCH_BUDGET_MS = 18_000;

/**
 * Largest original message MailShield downloads for a full Deep Check.
 * An engineering limit (download time inside Google's 30-second card limit,
 * memory, and storage), not a Gmail restriction: ADDON_RAW_MAX_BYTES, default
 * 5 MB, never above the EML parser's limit. Larger emails get a reduced,
 * disclosed Deep Check.
 */
export function rawMaxBytes(
  env: Record<string, string | undefined> = process.env,
) {
  const configured = Number(env.ADDON_RAW_MAX_BYTES);
  return Number.isInteger(configured) && configured > 0
    ? Math.min(configured, EML_FILE_SIZE_LIMIT)
    : EML_FILE_SIZE_LIMIT;
}

/** What a reduced Deep Check cannot examine, shown wherever its result is. */
export const REDUCED_MODE_GAPS = [
  "independent SPF, DKIM and DMARC verification (Gmail's reported authentication results are used instead)",
  "attachment contents and hashes (only names, types and sizes)",
  "the exact original headers and MIME structure",
];

export type FetchedMessage =
  | { mode: "RAW"; bytes: Buffer }
  | { mode: "PARSED"; message: gmail_v1.Schema$Message; reason: string };

type GmailError = {
  error?: {
    code?: number;
    message?: string;
    status?: string;
    errors?: { reason?: string; message?: string }[];
  };
};

/**
 * Maps a Gmail API error to a MailShield error code. Messages observed in the
 * Phase 6.5 proof of concept (403 in every case):
 * - "Expired access token"                       -> the per-message token expired
 * - "Access token does not grant access to the requested message" -> another message
 * - "No valid gmail addon scope provided."       -> no add-on access for this request
 * - reason "insufficientPermissions"             -> a scope is missing
 */
export function classifyGmailError(status: number, body: unknown) {
  const error = (body as GmailError | null)?.error;
  const message = String(error?.message ?? "");
  const reason = String(error?.errors?.[0]?.reason ?? "");
  if (status === 401) return "ADDON_TOKEN_REJECTED";
  if (status === 403) {
    if (/expired/i.test(message)) return "ADDON_TOKEN_EXPIRED";
    if (/does not grant access to the requested message/i.test(message))
      return "ADDON_MESSAGE_FORBIDDEN";
    if (
      reason === "insufficientPermissions" ||
      /no valid gmail addon scope|insufficient authentication scopes/i.test(
        message,
      )
    )
      return "ADDON_SCOPE_MISSING";
    return "ADDON_PERMISSION_DENIED";
  }
  if (status === 404) return "ADDON_MESSAGE_NOT_FOUND";
  if (status === 429 || status >= 500) return "ADDON_GMAIL_UNAVAILABLE";
  return "ADDON_MESSAGE_UNAVAILABLE";
}

/**
 * Token, message, and scope errors stop the fetch. Any other refusal of the
 * original message (metadata having succeeded) falls back to the reduced form.
 */
const PERMISSION_ERRORS = new Set([
  "ADDON_TOKEN_REJECTED",
  "ADDON_TOKEN_EXPIRED",
  "ADDON_MESSAGE_FORBIDDEN",
  "ADDON_SCOPE_MISSING",
  "ADDON_MESSAGE_NOT_FOUND",
]);

async function gmailGet(event: AddonEvent, query: string, deadline: number) {
  const id = event.gmail?.messageId;
  const userToken = event.authorizationEventObject?.userOAuthToken;
  const messageToken = event.gmail?.accessToken;
  if (!id || !userToken || !messageToken) throw new Error("ADDON_NO_MESSAGE");
  if (!/^[A-Za-z0-9:_-]{1,200}$/.test(id)) throw new Error("ADDON_NO_MESSAGE");
  const remaining = deadline - Date.now();
  if (remaining < 1_000) throw new Error("ADDON_GMAIL_TIMEOUT");
  try {
    const response = await fetch(`${GMAIL}${encodeURIComponent(id)}?${query}`, {
      headers: {
        authorization: `Bearer ${userToken}`,
        "x-goog-gmail-access-token": messageToken,
      },
      signal: AbortSignal.timeout(Math.min(REQUEST_TIMEOUT_MS, remaining)),
    });
    const body = (await response.json().catch(() => null)) as
      (gmail_v1.Schema$Message & GmailError) | null;
    logGmailRequest(query, response.status);
    return { status: response.status, body };
  } catch (error) {
    if (error instanceof Error && error.message.startsWith("ADDON_"))
      throw error;
    // Timeout or network failure: no Gmail data was received.
    const code =
      error instanceof Error && /timeout|abort/i.test(error.name)
        ? "ADDON_GMAIL_TIMEOUT"
        : "ADDON_GMAIL_UNAVAILABLE";
    logGmailRequest(query, code);
    throw new Error(code);
  }
}

/**
 * The single fetch of the opened email inside the consent click:
 * 1. metadata (small) for the size estimate;
 * 2. the original message if it is within rawMaxBytes(), else Gmail's parsed
 *    form (reduced Deep Check, never the original body twice).
 * Permission errors stop immediately with a specific code.
 */
export async function fetchOpenedMessage(
  event: AddonEvent,
  options: { maxBytes?: number; deadline?: number } = {},
): Promise<FetchedMessage> {
  const maxBytes = options.maxBytes ?? rawMaxBytes();
  const deadline = options.deadline ?? Date.now() + FETCH_BUDGET_MS;
  const meta = await gmailGet(event, "format=metadata", deadline);
  if (meta.status !== 200)
    throw new Error(classifyGmailError(meta.status, meta.body));
  const size = Number(meta.body?.sizeEstimate ?? 0);
  let reason: string;
  if (size > maxBytes) reason = "RAW_OVER_LIMIT";
  else {
    const raw = await gmailGet(event, "format=raw", deadline);
    if (raw.status === 200 && raw.body?.raw) {
      const bytes = Buffer.from(raw.body.raw, "base64url");
      if (bytes.length <= maxBytes) return { mode: "RAW", bytes };
      reason = "RAW_OVER_LIMIT";
    } else {
      const code = classifyGmailError(raw.status, raw.body);
      if (PERMISSION_ERRORS.has(code)) throw new Error(code);
      reason = `RAW_UNAVAILABLE_${raw.status}`;
    }
  }
  const full = await gmailGet(event, "format=full", deadline);
  if (full.status === 200 && full.body?.payload)
    return { mode: "PARSED", message: full.body, reason };
  throw new Error(
    full.status === 200
      ? "ADDON_MESSAGE_UNAVAILABLE"
      : classifyGmailError(full.status, full.body),
  );
}

/** Prisma client or the client of an open transaction. */
export type Db = Prisma.TransactionClient | typeof prisma;

/** A stored add-on email, if this Gmail message was sent before. */
export async function findStoredAddonMessage(
  userId: string,
  gmailMessageId: string,
  db: Db = prisma,
) {
  const email = await db.storedEmail.findFirst({
    where: { userId, source: "GMAIL_ADDON", gmailMessageId },
    select: { id: true, rawMessage: { select: { id: true } } },
  });
  return email
    ? {
        emailId: email.id,
        mode: email.rawMessage ? ("RAW" as const) : ("PARSED" as const),
      }
    : null;
}

function reducedNote(reason: string, maxBytes: number) {
  const why =
    reason === "RAW_OVER_LIMIT"
      ? `the original message is larger than MailShield's ${Math.round(maxBytes / 1024 / 1024)} MB limit for a full Deep Check`
      : "Gmail did not provide the original message";
  return `Reduced Deep Check: ${why}. Not examined: ${REDUCED_MODE_GAPS.join("; ")}. For a full analysis, download the message as .eml and upload it on the MailShield website.`;
}

export type PreparedAddonMessage =
  | {
      mode: "RAW";
      parsed: Awaited<ReturnType<typeof parseEml>>;
      raw: ReturnType<typeof encryptRawUpload>;
    }
  | {
      mode: "PARSED";
      parsed: ReturnType<typeof parseGmailMessage>;
      parseNote: string;
    };

/**
 * CPU work before any database write: parsing, and encrypting the original
 * message. Kept outside the per-message lock so the lock is held briefly.
 */
export async function prepareAddonMessage(
  userId: string,
  fetched: FetchedMessage,
): Promise<PreparedAddonMessage> {
  if (fetched.mode === "RAW")
    return {
      mode: "RAW",
      parsed: await parseEml(fetched.bytes, "gmail-addon.eml"),
      raw: encryptRawUpload(fetched.bytes, userId),
    };
  const parsed = parseGmailMessage(fetched.message);
  return {
    mode: "PARSED",
    parsed,
    parseNote: [parsed.parseNote, reducedNote(fetched.reason, rawMaxBytes())]
      .filter(Boolean)
      .join(" "),
  };
}

/**
 * Writes a prepared email for this user (encrypted content, and the
 * encrypted raw message when available). A second Deep Check of the same
 * Gmail message reuses the stored copy. Pass a transaction client to make
 * the writes part of the caller's transaction.
 */
export async function storePreparedAddonMessage(
  userId: string,
  gmailMessageId: string,
  prepared: PreparedAddonMessage,
  db: Db = prisma,
) {
  const existing = await findStoredAddonMessage(userId, gmailMessageId, db);
  if (existing) return { ...existing, reused: true };
  const retention = expiresAt();
  const { parsed } = prepared;
  if (prepared.mode === "RAW") {
    const duplicate = await db.storedEmail.findUnique({
      where: {
        userId_contentHash: {
          userId,
          contentHash: prepared.parsed.contentHash,
        },
      },
      select: { id: true },
    });
    if (duplicate)
      return { emailId: duplicate.id, mode: "RAW" as const, reused: true };
  }
  const stored = await db.storedEmail.create({
    data: {
      userId,
      source: "GMAIL_ADDON",
      gmailMessageId,
      ...(prepared.mode === "RAW"
        ? { contentHash: prepared.parsed.contentHash }
        : {}),
      uploadedAt: new Date(),
      sender: parsed.sender,
      replyTo: parsed.replyTo,
      recipients: parsed.recipients as Prisma.InputJsonValue,
      subject: parsed.subject,
      receivedAt: parsed.receivedAt,
      plainTextBody: null,
      selectedHeaders: parsed.selectedHeaders as Prisma.InputJsonValue,
      rawHeaders: parsed.rawHeaders as Prisma.InputJsonValue,
      contentTruncated: parsed.contentTruncated,
      parseNote:
        prepared.mode === "RAW"
          ? prepared.parsed.parseNote
          : prepared.parseNote,
      processingStatus: "NOT_ANALYZED",
      expiresAt: retention,
      attachments: {
        create:
          prepared.mode === "RAW"
            ? prepared.parsed.attachments
            : prepared.parsed.attachments.map((item) => ({
                fileName: item.fileName,
                mimeType: item.mimeType,
                sizeBytes: item.sizeBytes,
              })),
      },
      ...(prepared.mode === "RAW"
        ? {
            rawMessage: {
              create: {
                userId,
                ciphertext: prepared.raw.ciphertext,
                sha256: prepared.raw.sha256,
                sizeBytes: prepared.raw.sizeBytes,
                keyVersion: prepared.raw.keyVersion,
                expiresAt: retention,
              },
            },
          }
        : {}),
    },
  });
  await storeUploadedEmailContent(
    userId,
    stored.id,
    {
      plainTextBody: parsed.plainTextBody,
      extractedLinks: parsed.extractedLinks,
    },
    retention,
    db,
  );
  return { emailId: stored.id, mode: prepared.mode, reused: false };
}

/** Prepare and store in one step (no lock; used by scripts and tests). */
export async function storeAddonMessage(
  userId: string,
  gmailMessageId: string,
  fetched: FetchedMessage,
) {
  const existing = await findStoredAddonMessage(userId, gmailMessageId);
  if (existing) return { ...existing, reused: true };
  return storePreparedAddonMessage(
    userId,
    gmailMessageId,
    await prepareAddonMessage(userId, fetched),
  );
}
