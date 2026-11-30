/*
 * Legacy content migration (Phase 6.1). NOT run automatically.
 *
 * Emails imported before Phase 6.1 keep their body in plain text in
 * StoredEmail.plainTextBody. This script moves each such body (and its links)
 * into the encrypted EmailContent table and then clears the plain-text
 * columns, one email per transaction.
 *
 * Default is a dry run that prints counts only. Applying it changes
 * production data and must be explicitly approved by the project owner:
 *
 *   DATABASE_URL=... TOKEN_ENCRYPTION_KEY=... \
 *     npx tsx scripts/encrypt-legacy-content.ts                       # dry run
 *   npx tsx scripts/encrypt-legacy-content.ts --apply --confirm=ENCRYPT_LEGACY_CONTENT
 *
 * It never prints email content, subjects, or addresses. Rows that expire
 * are deleted by the existing 30-day retention whether or not this runs.
 */
import { PrismaPg } from "@prisma/adapter-pg";
import { PrismaClient } from "../lib/generated/prisma/client";
import { normalizeStoredLinks } from "../lib/analysis/types";
import {
  emailContentKey,
  hostsOf,
  linkHostHash,
  linkHostKey,
  sealEmailContent,
} from "../lib/email-content-core";

const apply = process.argv.includes("--apply");
const confirmed = process.argv.includes("--confirm=ENCRYPT_LEGACY_CONTENT");

async function main() {
  if (!process.env.DATABASE_URL) throw new Error("Set DATABASE_URL.");
  const prisma = new PrismaClient({
    adapter: new PrismaPg({ connectionString: process.env.DATABASE_URL }),
  });
  try {
    const where = {
      plainTextBody: { not: null },
      content: { is: null },
      expiresAt: { gt: new Date() },
    };
    const [count, bySource, nextExpiry, lastExpiry] = await Promise.all([
      prisma.storedEmail.count({ where }),
      prisma.storedEmail.groupBy({
        by: ["source"],
        where,
        _count: { _all: true },
      }),
      prisma.storedEmail.aggregate({ where, _min: { expiresAt: true } }),
      prisma.storedEmail.aggregate({ where, _max: { expiresAt: true } }),
    ]);
    console.log(
      JSON.stringify(
        {
          mode: apply ? "apply" : "dry-run",
          legacyPlainTextRows: count,
          bySource: Object.fromEntries(
            bySource.map((row) => [row.source, row._count._all]),
          ),
          earliestExpiry: nextExpiry._min.expiresAt,
          latestExpiry: lastExpiry._max.expiresAt,
        },
        null,
        2,
      ),
    );
    if (!apply) return;
    if (!confirmed)
      throw new Error(
        "Refusing to change data without --confirm=ENCRYPT_LEGACY_CONTENT.",
      );
    const master = Buffer.from(
      process.env.TOKEN_ENCRYPTION_KEY ?? "",
      "base64",
    );
    if (master.length !== 32)
      throw new Error("TOKEN_ENCRYPTION_KEY must decode to 32 bytes.");
    const contentKey = emailContentKey(master);
    const hostKey = linkHostKey(master);
    let migrated = 0;
    for (;;) {
      const batch = await prisma.storedEmail.findMany({
        where,
        select: {
          id: true,
          userId: true,
          source: true,
          plainTextBody: true,
          extractedLinks: true,
          expiresAt: true,
        },
        take: 50,
      });
      if (!batch.length) break;
      for (const row of batch) {
        const payload = {
          plainTextBody: row.plainTextBody ?? "",
          extractedLinks: normalizeStoredLinks(row.extractedLinks),
        };
        const sealed = sealEmailContent(
          payload,
          row.userId,
          row.id,
          contentKey,
        );
        await prisma.$transaction([
          prisma.emailContent.create({
            data: {
              storedEmailId: row.id,
              userId: row.userId,
              ciphertext: sealed.ciphertext,
              keyVersion: sealed.keyVersion,
              sizeBytes: sealed.sizeBytes,
              linkHostHashes: hostsOf(payload.extractedLinks).map((host) =>
                linkHostHash(host, row.userId, hostKey),
              ),
              source: `LEGACY_${row.source}`,
              expiresAt: row.expiresAt,
            },
          }),
          prisma.storedEmail.update({
            where: { id: row.id },
            data: { plainTextBody: null, extractedLinks: [] },
          }),
        ]);
        migrated++;
      }
    }
    console.log(JSON.stringify({ migrated }));
  } finally {
    await prisma.$disconnect();
  }
}

main().catch((error) => {
  console.error(error instanceof Error ? error.message : "Migration failed.");
  process.exit(1);
});
