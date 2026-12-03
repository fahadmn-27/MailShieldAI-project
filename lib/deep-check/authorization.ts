import "server-only";
import { prisma } from "../db";
import {
  assertDeepCheck,
  currentTier,
  enterDeepCheckUnchecked,
} from "../tier-context";

/*
 * Deep Check authorization: the user's explicit request to fully analyze one
 * email. Created only by a signed-in, same-origin request for that email.
 * Every content fetch, content read, and AI call runs inside withDeepCheck,
 * which re-checks the record each time.
 */
export const DEEP_CHECK_AUTHORIZATION_HOURS = 24;

/**
 * What the user explicitly asked for. One authorization covers exactly that
 * request: at most one Behavioral AI analysis and at most one Playbook run.
 */
export type DeepCheckScope = "FULL" | "BEHAVIORAL_ONLY" | "PLAYBOOK_ONLY";
export const SCOPE_ALLOWS = {
  behavioral: ["FULL", "BEHAVIORAL_ONLY"],
  playbook: ["FULL", "PLAYBOOK_ONLY"],
} as const;

export async function createDeepCheckAuthorization(
  userId: string,
  emailId: string,
  consent: { allowUrlSubmission: boolean; allowFileUpload: boolean },
  scope: DeepCheckScope = "FULL",
  /** Phase 6.5: where the consent was given and which text the user saw. */
  record: { origin?: "WEB" | "GMAIL_ADDON"; consentVersion?: string } = {},
  /** A transaction client, to create the record in the caller's transaction. */
  db: Pick<typeof prisma, "storedEmail" | "deepCheckAuthorization"> = prisma,
) {
  // Automatic work can never create a Deep Check.
  if (currentTier()?.kind === "BASIC")
    throw new Error("DEEP_CHECK_REQUIRES_USER");
  const email = await db.storedEmail.findFirst({
    where: { id: emailId, userId, expiresAt: { gt: new Date() } },
    select: { id: true },
  });
  if (!email) throw new Error("EMAIL_NOT_FOUND");
  return db.deepCheckAuthorization.create({
    data: {
      userId,
      storedEmailId: emailId,
      scope,
      allowUrlSubmission: consent.allowUrlSubmission === true,
      allowFileUpload: consent.allowFileUpload === true,
      origin: record.origin ?? "WEB",
      consentVersion: record.consentVersion ?? null,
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

/**
 * Re-checks, against the database, that the current Deep Check is still
 * authorized for this email: not expired, not revoked, owner unchanged.
 * Called before every content fetch, content read, and AI call, so expiry or
 * revocation stops work even in the middle of an investigation.
 */
export async function assertActiveDeepCheck(
  userId: string,
  emailId: string,
  operation: string,
) {
  const tier = assertDeepCheck(userId, emailId, operation);
  const record = await validAuthorization(tier.authorizationId, {
    userId,
    emailId,
  });
  if (!record) throw new Error("DEEP_CHECK_AUTHORIZATION_REQUIRED");
  return record;
}

/**
 * Uses the authorization's single Behavioral AI analysis. Throws if the user
 * did not ask for one, or if it has already been used.
 */
export async function consumeBehavioral(userId: string, emailId: string) {
  const record = await assertActiveDeepCheck(userId, emailId, "behavioral");
  const used = await prisma.deepCheckAuthorization.updateMany({
    where: {
      id: record.id,
      behavioralUsedAt: null,
      scope: { in: [...SCOPE_ALLOWS.behavioral] },
    },
    data: { behavioralUsedAt: new Date() },
  });
  if (!used.count) throw new Error("DEEP_CHECK_AUTHORIZATION_USED");
}
