/*
 * Phase 6.5 proof of concept: summarises a message downloaded from Gmail
 * ("Download message" / "Show original") with the same checks the add-on
 * server runs, so P4 (raw MIME), P6 (attachments), and P7 (independent
 * authentication) can be compared. Prints sizes, hashes, flags only.
 *
 *   npm run poc:compare-eml -- path/to/message.eml
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import PostalMime from "postal-mime";
import {
  systemResolver,
  verifyEmailAuthentication,
} from "../../lib/playbook/integrations/email-auth";

const file = process.argv[2];
if (!file) throw new Error("Usage: npm run poc:compare-eml -- message.eml");
const bytes = readFileSync(file);
const sha256 = (data: Buffer) =>
  createHash("sha256").update(data).digest("hex");
const names = (
  bytes
    .toString("latin1")
    .split(/\r?\n\r?\n/)[0]
    .match(/^[A-Za-z0-9-]+(?=:)/gm) ?? []
).map((n) => n.toLowerCase());
const parsed = await PostalMime.parse(bytes);
const auth = await verifyEmailAuthentication(
  bytes,
  { clientIp: null, mailFrom: null, helo: null },
  systemResolver,
);
console.log(
  JSON.stringify(
    {
      bytes: bytes.length,
      sha256: sha256(bytes),
      crlfLineEndings: bytes.includes(Buffer.from("\r\n")),
      receivedCount: names.filter((n) => n === "received").length,
      has: Object.fromEntries(
        [
          "authentication-results",
          "dkim-signature",
          "arc-authentication-results",
          "received-spf",
          "return-path",
          "message-id",
        ].map((h) => [h, names.includes(h)]),
      ),
      attachments: parsed.attachments.map((a) => {
        const data = Buffer.from(a.content as ArrayBuffer);
        return { bytes: data.length, sha256: sha256(data) };
      }),
      auth: {
        spf: auth.spf,
        dkim: auth.dkim,
        dmarc: auth.dmarc,
        aligned: auth.aligned,
      },
    },
    null,
    2,
  ),
);
