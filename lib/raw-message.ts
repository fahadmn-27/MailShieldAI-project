import "server-only";
import { createHash } from "node:crypto";
import { prisma } from "./db";
import { requireEnv } from "./server-env";
import { fetchRawMessage } from "./gmail/content-client";
import { assertActiveDeepCheck } from "./deep-check/authorization";
import { decodeBase64UrlBytes } from "./gmail/parser";
import {
  GMAIL_RAW_SIZE_LIMIT,
  openRawMessage,
  rawMessageKey,
  sealRawMessage,
} from "./raw-message-core";

function key() {
  const master = Buffer.from(requireEnv("TOKEN_ENCRYPTION_KEY"), "base64");
  if (master.length !== 32)
    throw new Error("TOKEN_ENCRYPTION_KEY must decode to exactly 32 bytes.");
  return rawMessageKey(master);
}

/** Encrypts an uploaded EML file for storage alongside its StoredEmail row. */
export function encryptRawUpload(bytes: Buffer, userId: string) {
  return sealRawMessage(bytes, userId, key());
}

export type RawMessageResult =
  | {
      available: true;
      source: "EML_UPLOAD" | "GMAIL_ADDON" | "GMAIL";
      bytes: Buffer;
      sha256: string;
    }
  | { available: false; reason: string };

/**
 * The only way to read a raw message. Server-side only; no route exposes it.
 * Ownership and retention are re-checked on every call, so an expired or
 * foreign message is unavailable even before physical cleanup runs.
 * An unavailable message is reported as such and is never evidence of safety.
 * Only inside a Deep Check of this email (Phase 6.1).
 */
export async function loadRawMessage(
  userId: string,
  storedEmailId: string,
): Promise<RawMessageResult> {
  await assertActiveDeepCheck(userId, storedEmailId, "loadRawMessage");
  const now = new Date();
  const email = await prisma.storedEmail.findFirst({
    where: { id: storedEmailId, userId, expiresAt: { gt: now } },
    select: {
      source: true,
      gmailMessageId: true,
      gmailConnection: true,
      rawMessage: true,
    },
  });
  if (!email) return { available: false, reason: "EMAIL_NOT_FOUND_OR_EXPIRED" };

  // Uploaded files and Gmail Add-on emails: only the stored encrypted
  // original. Add-on emails never fall back to the mailbox connection.
  if (email.source === "EML_UPLOAD" || email.source === "GMAIL_ADDON") {
    const record = email.rawMessage;
    if (!record || record.expiresAt <= now)
      return { available: false, reason: "RAW_NOT_STORED" };
    try {
      const bytes = openRawMessage(record, userId, key());
      return {
        available: true,
        source: email.source,
        bytes,
        sha256: record.sha256,
      };
    } catch (error) {
      return {
        available: false,
        reason: error instanceof Error ? error.message : "RAW_DECRYPT_FAILED",
      };
    }
  }

  const connection = email.gmailConnection;
  if (
    !connection ||
    connection.userId !== userId ||
    connection.status !== "CONNECTED"
  )
    return { available: false, reason: "GMAIL_NOT_CONNECTED" };
  if (!email.gmailMessageId)
    return { available: false, reason: "GMAIL_ID_MISSING" };
  try {
    const raw = await fetchRawMessage(connection, {
      userId,
      emailId: storedEmailId,
      gmailMessageId: email.gmailMessageId,
    });
    if (!raw) return { available: false, reason: "GMAIL_RAW_EMPTY" };
    const bytes = decodeBase64UrlBytes(raw);
    if (bytes.length > GMAIL_RAW_SIZE_LIMIT)
      return { available: false, reason: "GMAIL_RAW_TOO_LARGE" };
    return {
      available: true,
      source: "GMAIL",
      bytes,
      sha256: createHash("sha256").update(bytes).digest("hex"),
    };
  } catch {
    return { available: false, reason: "GMAIL_RAW_FETCH_FAILED" };
  }
}
