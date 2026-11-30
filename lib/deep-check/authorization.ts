import "server-only";
import { prisma } from "../db";
import { enterDeepCheckUnchecked, currentTier } from "../tier-context";

/*
 * Deep Check authorization: the user's explicit request to fully analyze one
 * email. Created only by a signed-in, same-origin request for that email.
 * Every content fetch, content read, and AI call runs inside withDeepCheck,
 * which re-checks the record each time.
 */
export const DEEP_CHECK_AUTHORIZATION_HOURS = 24;

export async function createDeepCheckAuthorization(
  userId: string,
  emailId: string,
  consent: { allowUrlSubmission: boolean; allowFileUpload: boolean },
) {
  // Automatic work can never create a Deep Check.
  if (currentTier()?.kind === "BASIC")
    throw new Error("DEEP_CHECK_REQUIRES_USER");
  const email = await prisma.storedEmail.findFirst({
    where: { id: emailId, userId, expiresAt: { gt: new Date() } },
    select: { id: true },
  });
  if (!email) throw new Error("EMAIL_NOT_FOUND");
  return prisma.deepCheckAuthorization.create({
    data: {
      userId,
      storedEmailId: emailId,
      allowUrlSubmission: consent.allowUrlSubmission === true,
      allowFileUpload: consent.allowFileUpload === true,
      expiresAt: new Date(
        Date.now() + DEEP_CHECK_AUTHORIZATION_HOURS * 3_600_000,
      ),
    },
  });
}

/** A valid (unexpired, unrevoked, owner-matched) authorization, or null. */
export async function validAuthorization(
  authorizationId: string | null | undefined,
  expected?: { userId?: string; emailId?: string },
) {
  if (!authorizationId) return null;
  const record = await prisma.deepCheckAuthorization.findUnique({
    where: { id: authorizationId },
    include: { storedEmail: { select: { userId: true, expiresAt: true } } },
  });
  const now = new Date();
  if (
    !record ||
    record.revokedAt ||
    record.expiresAt <= now ||
    record.storedEmail.expiresAt <= now ||
    record.storedEmail.userId !== record.userId ||
    (expected?.userId && record.userId !== expected.userId) ||
    (expected?.emailId && record.storedEmailId !== expected.emailId)
  )
    return null;
  return record;
}

/** Runs work as a Deep Check of one email, after verifying its authorization. */
export async function withDeepCheck<T>(
  authorizationId: string | null | undefined,
  expected: { userId: string; emailId: string },
  work: () => Promise<T>,
): Promise<T> {
  const record = await validAuthorization(authorizationId, expected);
  if (!record) throw new Error("DEEP_CHECK_AUTHORIZATION_REQUIRED");
  return enterDeepCheckUnchecked(
    {
      kind: "DEEP_CHECK",
      userId: record.userId,
      emailId: record.storedEmailId,
      authorizationId: record.id,
    },
    work,
  );
}
