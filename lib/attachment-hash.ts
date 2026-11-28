import { createHash } from "node:crypto";

/**
 * Hashes attachment bytes in memory. The bytes are never written to disk,
 * stored, opened, or executed; only the digests are kept.
 */
export function hashAttachment(content: Uint8Array) {
  return {
    sha256: createHash("sha256").update(content).digest("hex"),
    md5: createHash("md5").update(content).digest("hex"),
  };
}
