import "server-only";
import { prisma } from "./db";
export async function cleanupExpiredEmails(now = new Date()) {
  // Raw messages cascade with their email; they are also removed on their own
  // timestamp so encrypted originals never outlive the retention period.
  const raw = await prisma.rawMessage.deleteMany({
    where: { expiresAt: { lte: now } },
  });
  const emails = await prisma.storedEmail.deleteMany({
    where: { expiresAt: { lte: now } },
  });
  return { count: emails.count, rawMessages: raw.count };
}
