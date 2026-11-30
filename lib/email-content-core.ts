import { createHmac } from "node:crypto";
import {
  deriveSubkey,
  openBytesWithKey,
  sealBytesWithKey,
} from "./crypto-core";
import type { NormalizedLink } from "./analysis/types";

/*
 * Encryption for email content fetched by a Deep Check. AES-256-GCM with an
 * HKDF subkey of TOKEN_ENCRYPTION_KEY; the additional data binds each
 * ciphertext to its owner and email, so a row copied elsewhere fails to open.
 */
export const EMAIL_CONTENT_KEY_VERSION = "content-v1";

export type EmailContentPayload = {
  plainTextBody: string;
  extractedLinks: NormalizedLink[];
};

export function emailContentKey(master: Buffer) {
  return deriveSubkey(
    master,
    `mailshield/email-content/${EMAIL_CONTENT_KEY_VERSION}`,
  );
}
export function linkHostKey(master: Buffer) {
  return deriveSubkey(master, "mailshield/link-host-hash/v1");
}

const aad = (userId: string, emailId: string) =>
  `mailshield|${EMAIL_CONTENT_KEY_VERSION}|${userId}|${emailId}`;

export function sealEmailContent(
  payload: EmailContentPayload,
  userId: string,
  emailId: string,
  key: Buffer,
) {
  const bytes = Buffer.from(JSON.stringify(payload), "utf8");
  return {
    ciphertext: sealBytesWithKey(bytes, key, aad(userId, emailId)),
    keyVersion: EMAIL_CONTENT_KEY_VERSION,
    sizeBytes: bytes.length,
  };
}

/** Fails closed on a wrong owner, wrong email, or tampered ciphertext. */
export function openEmailContent(
  record: {
    ciphertext: Uint8Array;
    keyVersion: string;
    userId: string;
    storedEmailId: string;
  },
  userId: string,
  emailId: string,
  key: Buffer,
): EmailContentPayload {
  if (record.userId !== userId || record.storedEmailId !== emailId)
    throw new Error("EMAIL_CONTENT_FORBIDDEN");
  if (record.keyVersion !== EMAIL_CONTENT_KEY_VERSION)
    throw new Error("EMAIL_CONTENT_KEY_UNSUPPORTED");
  const bytes = openBytesWithKey(record.ciphertext, key, aad(userId, emailId));
  const parsed = JSON.parse(bytes.toString("utf8")) as EmailContentPayload;
  return {
    plainTextBody: String(parsed.plainTextBody ?? ""),
    extractedLinks: Array.isArray(parsed.extractedLinks)
      ? parsed.extractedLinks
      : [],
  };
}

/** Keyed hash of a hostname, per user, so links can be matched without plain text. */
export function linkHostHash(host: string, userId: string, key: Buffer) {
  return createHmac("sha256", key)
    .update(`${userId}|${host.trim().toLowerCase()}`)
    .digest("hex");
}

export function hostsOf(links: NormalizedLink[]) {
  const hosts = new Set<string>();
  for (const link of links)
    try {
      hosts.add(new URL(link.url).hostname.toLowerCase());
    } catch {
      /* not a URL */
    }
  return [...hosts].slice(0, 100);
}

/** Prisma `omit` for StoredEmail queries that must not load legacy content columns. */
export const CONTENT_COLUMNS_OMIT = {
  plainTextBody: true,
  extractedLinks: true,
} as const;
