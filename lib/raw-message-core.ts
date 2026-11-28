import { createHash } from "node:crypto";
import {
  deriveSubkey,
  openBytesWithKey,
  sealBytesWithKey,
} from "./crypto-core";

export const RAW_MESSAGE_KEY_VERSION = "raw-v1";
export const GMAIL_RAW_SIZE_LIMIT = 30 * 1024 * 1024;

export function rawMessageKey(master: Buffer) {
  return deriveSubkey(
    master,
    `mailshield/raw-message/${RAW_MESSAGE_KEY_VERSION}`,
  );
}

function aad(userId: string, sha256: string) {
  return `mailshield|${RAW_MESSAGE_KEY_VERSION}|${userId}|${sha256}`;
}

export function sealRawMessage(bytes: Buffer, userId: string, key: Buffer) {
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  return {
    ciphertext: sealBytesWithKey(bytes, key, aad(userId, sha256)),
    sha256,
    sizeBytes: bytes.length,
    keyVersion: RAW_MESSAGE_KEY_VERSION,
  };
}

/**
 * Decrypts and verifies a stored raw message. Fails closed: a wrong owner,
 * tampered ciphertext, or content that no longer matches its recorded hash
 * throws instead of returning data.
 */
export function openRawMessage(
  record: {
    ciphertext: Uint8Array;
    sha256: string;
    keyVersion: string;
    userId: string;
  },
  requestingUserId: string,
  key: Buffer,
) {
  if (record.userId !== requestingUserId)
    throw new Error("RAW_MESSAGE_FORBIDDEN");
  if (record.keyVersion !== RAW_MESSAGE_KEY_VERSION)
    throw new Error("RAW_MESSAGE_KEY_UNSUPPORTED");
  const bytes = openBytesWithKey(
    record.ciphertext,
    key,
    aad(requestingUserId, record.sha256),
  );
  const actual = createHash("sha256").update(bytes).digest("hex");
  if (actual !== record.sha256) throw new Error("RAW_MESSAGE_INTEGRITY_FAILED");
  return bytes;
}
