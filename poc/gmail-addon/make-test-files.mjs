/*
 * Creates the synthetic attachments for the Phase 6.5 proof of concept and
 * prints their SHA-256 hashes. Deterministic: the same files on every run.
 *
 *   node poc/gmail-addon/make-test-files.mjs
 *
 * Output folder: poc-files/ (ignored by git).
 */
import { createHash } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";

mkdirSync("poc-files", { recursive: true });
const sha256 = (data) => createHash("sha256").update(data).digest("hex");

/** Deterministic pseudo-random bytes (SHA-256 counter mode). */
function bytes(size, seed) {
  const out = Buffer.alloc(size);
  for (let offset = 0, n = 0; offset < size; n++) {
    const block = createHash("sha256").update(`${seed}:${n}`).digest();
    block.copy(out, offset, 0, Math.min(32, size - offset));
    offset += 32;
  }
  return out;
}

const files = {
  "poc-note.txt": Buffer.from(
    "MailShield proof-of-concept attachment.\nSynthetic test data, no personal information.\n",
    "utf8",
  ),
  "poc-data-1mb.dat": bytes(1024 * 1024, "mailshield-poc-1mb"),
  "poc-data-20mb.dat": bytes(20 * 1024 * 1024, "mailshield-poc-20mb"),
};
for (const [name, data] of Object.entries(files)) {
  writeFileSync(`poc-files/${name}`, data);
  console.log(`${name}\t${data.length} bytes\tsha256 ${sha256(data)}`);
}
