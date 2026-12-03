import "server-only";
import { prisma } from "./db";
import { requireEnv } from "./server-env";
import { normalizeStoredLinks } from "./analysis/types";
import { assertNotBasic } from "./tier-context";
import { assertActiveDeepCheck } from "./deep-check/authorization";
import {
  emailContentKey,
  hostsOf,
  linkHostHash,
  linkHostKey,
  openEmailContent,
  sealEmailContent,
  type EmailContentPayload,
} from "./email-content-core";

/*
 * The only module that reads or writes email body content.
 * - Writing, and reading for analysis, needs a Deep Check for that email.
 * - Showing content to its owner works outside automatic work only.
 * Legacy rows (imported before Phase 6.1) still hold plain text in
 * StoredEmail.plainTextBody; they are read here until they expire or a
 * separately approved migration encrypts them.
 */

function master() {
  const value = Buffer.from(requireEnv("TOKEN_ENCRYPTION_KEY"), "base64");
  if (value.length !== 32)
    throw new Error("TOKEN_ENCRYPTION_KEY must decode to exactly 32 bytes.");
  return value;
}

export type EmailContentRead = EmailContentPayload & {
  storage: "ENCRYPTED" | "LEGACY_PLAINTEXT";
};

async function read(
  userId: string,
  emailId: string,
): Promise<EmailContentRead | null> {
  const email = await prisma.storedEmail.findFirst({
    where: { id: emailId, userId, expiresAt: { gt: new Date() } },
    select: {
      plainTextBody: true,
      extractedLinks: true,
      content: true,
    },
  });
  if (!email) return null;
  if (email.content)
    return {
      ...openEmailContent(
        email.content,
        userId,
        emailId,
        emailContentKey(master()),
      ),
      storage: "ENCRYPTED",
    };
  if (email.plainTextBody !== null)
    return {
      plainTextBody: email.plainTextBody,
      extractedLinks: normalizeStoredLinks(email.extractedLinks),
      storage: "LEGACY_PLAINTEXT",
    };
  return null;
}

/** Content for analysis: only inside a Deep Check of this email. */
export async function readEmailContentForDeepCheck(
  userId: string,
  emailId: string,
) {
  await assertActiveDeepCheck(userId, emailId, "readEmailContent");
  return read(userId, emailId);
}

/** Content shown to its owner on their own page; never in automatic work. */
export async function readEmailContentForOwner(
  userId: string,
  emailId: string,
) {
  assertNotBasic("readEmailContentForOwner");
  return read(userId, emailId);
}

/** Stores fetched content encrypted. Only inside a Deep Check of this email. */
export async function storeEmailContent(
  userId: string,
  emailId: string,
  payload: EmailContentPayload,
  source: "GMAIL" | "EML_UPLOAD" | "GMAIL_ADDON",
  expiresAt: Date,
) {
  await assertActiveDeepCheck(userId, emailId, "storeEmailContent");
  return writeEncrypted(userId, emailId, payload, source, expiresAt);
}

/**
 * EML uploads: the user handed over the whole file, so its content is
 * stored encrypted at upload time. It is not analyzed until a Deep Check.
 */
export async function storeUploadedEmailContent(
  userId: string,
  emailId: string,
  payload: EmailContentPayload,
  expiresAt: Date,
  /** A transaction client, to write as part of the caller's transaction. */
  db: Pick<typeof prisma, "emailContent"> = prisma,
) {
  assertNotBasic("storeUploadedEmailContent");
  return writeEncrypted(userId, emailId, payload, "EML_UPLOAD", expiresAt, db);
}

async function writeEncrypted(
  userId: string,
  emailId: string,
  payload: EmailContentPayload,
  source: string,
  expiresAt: Date,
  db: Pick<typeof prisma, "emailContent"> = prisma,
) {
  const key = master();
  const sealed = sealEmailContent(
    payload,
    userId,
    emailId,
    emailContentKey(key),
  );
  const hostKey = linkHostKey(key);
  const linkHostHashes = hostsOf(payload.extractedLinks).map((host) =>
    linkHostHash(host, userId, hostKey),
  );
  const data = {
    ciphertext: sealed.ciphertext,
    keyVersion: sealed.keyVersion,
    sizeBytes: sealed.sizeBytes,
    linkHostHashes,
    source,
    fetchedAt: new Date(),
    expiresAt,
  };
  await db.emailContent.upsert({
    where: { storedEmailId: emailId },
    create: { storedEmailId: emailId, userId, ...data },
    update: data,
  });
}

/** Keyed hashes of hostnames, for similar-message search without plain text. */
export function hostHashesFor(userId: string, hosts: string[]) {
  const key = linkHostKey(master());
  return hosts.map((host) => linkHostHash(host, userId, key));
}
