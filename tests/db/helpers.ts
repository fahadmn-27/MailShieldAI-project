import { randomBytes } from "node:crypto";

/**
 * Database tests run only when TEST_DATABASE_URL points at a disposable,
 * fully migrated PostgreSQL database. They never use DATABASE_URL directly,
 * so a developer's real database cannot be touched by accident.
 */
export const databaseUrl = process.env.TEST_DATABASE_URL;
export const skipReason = databaseUrl
  ? false
  : "TEST_DATABASE_URL is not set; skipping database tests.";

export async function loadServerModules() {
  process.env.DATABASE_URL = databaseUrl;
  process.env.TOKEN_ENCRYPTION_KEY ||= randomBytes(32).toString("base64");
  const root = new URL("../../", import.meta.url);
  const load = (path: string) => import(new URL(path, root).href);
  return { load };
}

export function uniqueId(prefix: string) {
  return `${prefix}-${randomBytes(6).toString("hex")}`;
}

/**
 * Phase 6.1: a Playbook run needs the user's Deep Check authorization for
 * that email, as the routes create it. Same arguments as startPlaybookRun,
 * with per-check consent in the last argument.
 */
export async function startAuthorizedRun(
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  m: any,
  userId: string,
  emailId: string,
  trigger: "USER" = "USER",
  engine?: unknown,
  consent: { allowUrlSubmission?: boolean; allowFileUpload?: boolean } = {},
) {
  const { load } = await loadServerModules();
  const authorization = await load("lib/deep-check/authorization.ts");
  const record = await authorization.createDeepCheckAuthorization(
    userId,
    emailId,
    {
      allowUrlSubmission: consent.allowUrlSubmission === true,
      allowFileUpload: consent.allowFileUpload === true,
    },
  );
  return m.orchestrator.startPlaybookRun(userId, emailId, trigger, engine, {
    authorizationId: record.id,
  });
}

/** Runs work inside a Deep Check of one email (creates the authorization). */
export async function asDeepCheck<T>(
  userId: string,
  emailId: string,
  work: () => Promise<T>,
) {
  const { load } = await loadServerModules();
  const authorization = await load("lib/deep-check/authorization.ts");
  const record = await authorization.createDeepCheckAuthorization(
    userId,
    emailId,
    { allowUrlSubmission: false, allowFileUpload: false },
  );
  return authorization.withDeepCheck(record.id, { userId, emailId }, work);
}
