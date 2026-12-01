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

/*
 * Phase 6.5: the add-on's single fetch of the opened email, inside the
 * user's consent click, with the user's token plus the per-message token.
 * Both tokens are used only here, in memory, and are never stored, logged,
 * or passed on. Preferred: the raw RFC 822 message (full headers, body, and
 * attachments, enabling independent SPF/DKIM/DMARC verification). Fallback:
 * Gmail's parsed form, a REDUCED Deep Check whose gaps the report discloses.
 */

const GMAIL = "https://gmail.googleapis.com/gmail/v1/users/me/messages/";
const FETCH_TIMEOUT_MS = 10_000;

export type FetchedMessage =
  | { mode: "RAW"; bytes: Buffer }
  | { mode: "PARSED"; message: gmail_v1.Schema$Message; reason: string };

async function gmailGet(event: AddonEvent, query: string) {
  const id = event.gmail?.messageId;
  const userToken = event.authorizationEventObject?.userOAuthToken;
  const messageToken = event.gmail?.accessToken;
  if (!id || !userToken || !messageToken) throw new Error("ADDON_NO_MESSAGE");
  if (!/^[A-Za-z0-9:_-]{1,200}$/.test(id)) throw new Error("ADDON_NO_MESSAGE");
  const response = await fetch(`${GMAIL}${encodeURIComponent(id)}?${query}`, {
    headers: {
      authorization: `Bearer ${userToken}`,
      "x-goog-gmail-access-token": messageToken,
    },
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  });
  const body = (await response.json().catch(() => null)) as
    (gmail_v1.Schema$Message & { error?: { status?: string } }) | null;
  return { status: response.status, body };
}

export async function fetchOpenedMessage(
  event: AddonEvent,
): Promise<FetchedMessage> {
  const raw = await gmailGet(event, "format=raw");
  if (raw.status === 200 && raw.body?.raw) {
    const bytes = Buffer.from(raw.body.raw, "base64url");
    if (bytes.length <= EML_FILE_SIZE_LIMIT) return { mode: "RAW", bytes };
    // Too large for full analysis: fall back to the parsed form.
    const parsed = await gmailGet(event, "format=full");
    if (parsed.status === 200 && parsed.body)
      return { mode: "PARSED", message: parsed.body, reason: "RAW_TOO_LARGE" };
    throw new Error("ADDON_MESSAGE_UNAVAILABLE");
  }
  if (raw.status === 401) throw new Error("ADDON_TOKEN_REJECTED");
  const full = await gmailGet(event, "format=full");
  if (full.status === 200 && full.body)
    return { mode: "PARSED", message: full.body, reason: `RAW_${raw.status}` };
  if (full.status === 401) throw new Error("ADDON_TOKEN_REJECTED");
  throw new Error("ADDON_MESSAGE_UNAVAILABLE");
}

/**
 * Stores the fetched email for this user (encrypted content, and the
 * encrypted raw message when available). A second Deep Check of the same
 * Gmail message reuses the stored copy.
 */
export async function storeAddonMessage(
  userId: string,
  gmailMessageId: string,
  fetched: FetchedMessage,
) {
  const existing = await prisma.storedEmail.findFirst({
    where: { userId, source: "GMAIL_ADDON", gmailMessageId },
    select: { id: true },
  });
  if (existing)
    return { emailId: existing.id, mode: fetched.mode, reused: true };
  const retention = expiresAt();
  if (fetched.mode === "RAW") {
    const parsed = await parseEml(fetched.bytes, "gmail-addon.eml");
    const duplicate = await prisma.storedEmail.findUnique({
      where: {
        userId_contentHash: { userId, contentHash: parsed.contentHash },
      },
      select: { id: true },
    });
    if (duplicate)
      return { emailId: duplicate.id, mode: fetched.mode, reused: true };
    const raw = encryptRawUpload(fetched.bytes, userId);
    const stored = await prisma.storedEmail.create({
      data: {
        userId,
        source: "GMAIL_ADDON",
        gmailMessageId,
        contentHash: parsed.contentHash,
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
        parseNote: parsed.parseNote,
        processingStatus: "NOT_ANALYZED",
        expiresAt: retention,
        attachments: { create: parsed.attachments },
        rawMessage: {
          create: {
            userId,
            ciphertext: raw.ciphertext,
            sha256: raw.sha256,
            sizeBytes: raw.sizeBytes,
            keyVersion: raw.keyVersion,
            expiresAt: retention,
          },
        },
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
    );
    return { emailId: stored.id, mode: fetched.mode, reused: false };
  }
  // Reduced: Gmail's parsed form (no raw bytes, so no independent DKIM check).
  const parsed = parseGmailMessage(fetched.message);
  const stored = await prisma.storedEmail.create({
    data: {
      userId,
      source: "GMAIL_ADDON",
      gmailMessageId,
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
      parseNote: [
        parsed.parseNote,
        `Reduced Deep Check (${fetched.reason}): the original message was not available, so independent authentication checks and attachment contents are not analyzed. Upload the .eml for a full analysis.`,
      ]
        .filter(Boolean)
        .join(" "),
      processingStatus: "NOT_ANALYZED",
      expiresAt: retention,
      attachments: {
        create: parsed.attachments.map((item) => ({
          fileName: item.fileName,
          mimeType: item.mimeType,
          sizeBytes: item.sizeBytes,
        })),
      },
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
  );
  return { emailId: stored.id, mode: fetched.mode, reused: false };
}
