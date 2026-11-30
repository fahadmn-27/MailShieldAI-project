import "server-only";
import { prisma } from "./db";
export async function cleanupExpiredEmails(now = new Date()) {
  // Raw messages cascade with their email; they are also removed on their own
  // timestamp so encrypted originals never outlive the retention period.
  const raw = await prisma.rawMessage.deleteMany({
    where: { expiresAt: { lte: now } },
  });
  // Encrypted Deep Check content never outlives its own timestamp either.
  await prisma.emailContent.deleteMany({ where: { expiresAt: { lte: now } } });
  const emails = await prisma.storedEmail.deleteMany({
    where: { expiresAt: { lte: now } },
  });
  // Expired threat-intelligence cache entries and old rate-limit windows.
  await prisma.externalLookupCache.deleteMany({
    where: { expiresAt: { lte: now } },
  });
  await prisma.externalRateLimit.deleteMany({
    where: { windowStart: { lt: new Date(now.getTime() - 2 * 86_400_000) } },
  });
  return { count: emails.count, rawMessages: raw.count };
}
