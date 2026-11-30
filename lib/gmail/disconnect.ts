import "server-only";
import { prisma } from "../db";
import { disconnectedCredentialState } from "../data-controls";
import { revokeConnectionToken } from "./client";
import { disableMonitoring } from "./monitor";

/**
 * Disconnects Gmail for a user and stops all background processing for it:
 * the watch is stopped, the token revoked and deleted, pending pushes and
 * queued Basic Analysis retries are skipped (they require a connected
 * mailbox), and outstanding Deep Check authorizations are revoked so no
 * content fetch, AI call, or resumed investigation stage can run.
 */
export async function disconnectGmail(userId: string) {
  const connection = await prisma.gmailConnection.findUnique({
    where: { userId },
  });
  if (!connection) return false;
  if (connection.monitoringEnabled) await disableMonitoring(userId);
  await revokeConnectionToken(connection);
  await prisma.gmailConnection.update({
    where: { id: connection.id },
    data: disconnectedCredentialState(),
  });
  await prisma.deepCheckAuthorization.updateMany({
    where: { userId, revokedAt: null },
    data: { revokedAt: new Date() },
  });
  return true;
}
