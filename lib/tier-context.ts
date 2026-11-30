import { AsyncLocalStorage } from "node:async_hooks";

/*
 * Analysis tier of the code that is running.
 *
 * - BASIC: automatic, metadata-only work (Pub/Sub push, maintenance, cron,
 *   imports). Content reads, content fetches, and AI calls throw.
 * - DEEP_CHECK: entered only by lib/deep-check/authorization.ts after it has
 *   verified the user's DeepCheckAuthorization record for one email. Content
 *   access is limited to that email.
 * - no tier (a signed-in user's own page or route): content may be shown to
 *   its owner, but fetching it from Gmail or sending it to an AI provider
 *   still requires DEEP_CHECK.
 */
export type Tier =
  | { kind: "BASIC" }
  | {
      kind: "DEEP_CHECK";
      userId: string;
      emailId: string;
      authorizationId: string;
    };

const store = new AsyncLocalStorage<Tier>();

export class TierViolation extends Error {
  constructor(operation: string) {
    super("TIER_VIOLATION");
    this.name = "TierViolation";
    this.operation = operation;
  }
  operation: string;
}

export function currentTier(): Tier | null {
  return store.getStore() ?? null;
}

/** Runs automatic work as metadata-only. */
export function runBasic<T>(work: () => T): T {
  return store.run({ kind: "BASIC" }, work);
}

/**
 * Internal: only lib/deep-check/authorization.ts may call this, after
 * checking the authorization record (enforced by an ESLint rule and a test).
 */
export function enterDeepCheckUnchecked<T>(
  tier: Extract<Tier, { kind: "DEEP_CHECK" }>,
  work: () => T,
): T {
  return store.run(tier, work);
}

/** Throws unless the caller runs inside a Deep Check for exactly this email. */
export function assertDeepCheck(
  userId: string,
  emailId: string,
  operation: string,
) {
  const tier = currentTier();
  if (
    tier?.kind !== "DEEP_CHECK" ||
    tier.userId !== userId ||
    tier.emailId !== emailId
  )
    throw new TierViolation(operation);
  return tier;
}

/** Throws inside automatic (metadata-only) work. */
export function assertNotBasic(operation: string) {
  if (currentTier()?.kind === "BASIC") throw new TierViolation(operation);
}
