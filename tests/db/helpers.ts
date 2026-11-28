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
