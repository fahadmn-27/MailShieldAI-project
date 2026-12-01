/*
 * Phase 6.5 (Option C): least-privilege Gmail integration.
 *
 * The active integration is the MailShield Gmail Add-on, which only uses
 * gmail.addons.execute, gmail.addons.current.message.action and
 * userinfo.email (declared in its deployment file, not requested here).
 *
 * The earlier website Gmail integration (automatic monitoring, import,
 * labels, website Gmail Deep Check) is kept DORMANT for future activation.
 * It can run, and restricted Gmail scopes can be requested, only when BOTH
 * flags are set:
 *   GMAIL_MONITORING_ENABLED=true          (an explicit product decision)
 *   GMAIL_RESTRICTED_SCOPES_VERIFIED=true  (Google's restricted-scope
 *                                           verification and CASA done)
 * Neither is set in any environment.
 */

/** Gmail scopes Google classifies as restricted (plus the full-access scope). */
export const RESTRICTED_GMAIL_SCOPES = [
  "https://mail.google.com/",
  "https://www.googleapis.com/auth/gmail.readonly",
  "https://www.googleapis.com/auth/gmail.modify",
  "https://www.googleapis.com/auth/gmail.metadata",
  "https://www.googleapis.com/auth/gmail.compose",
  "https://www.googleapis.com/auth/gmail.insert",
  "https://www.googleapis.com/auth/gmail.settings.basic",
  "https://www.googleapis.com/auth/gmail.settings.sharing",
] as const;

export const GMAIL_INTEGRATION_DISABLED = "GMAIL_INTEGRATION_DISABLED";

export function gmailIntegrationEnabled(
  env: Record<string, string | undefined> = process.env,
) {
  return (
    env.GMAIL_MONITORING_ENABLED === "true" &&
    env.GMAIL_RESTRICTED_SCOPES_VERIFIED === "true"
  );
}

/** Throws unless the dormant integration has been explicitly re-activated. */
export function assertGmailIntegrationEnabled(
  env: Record<string, string | undefined> = process.env,
) {
  if (!gmailIntegrationEnabled(env))
    throw new Error(GMAIL_INTEGRATION_DISABLED);
}

/** Refuses any restricted Gmail scope while the integration is dormant. */
export function assertScopesAllowed(
  scopes: readonly string[],
  env: Record<string, string | undefined> = process.env,
) {
  const restricted = scopes.filter((scope) =>
    (RESTRICTED_GMAIL_SCOPES as readonly string[]).includes(scope),
  );
  if (restricted.length && !gmailIntegrationEnabled(env))
    throw new Error("GMAIL_RESTRICTED_SCOPE_BLOCKED");
}

export const GMAIL_ADDON_NOTICE =
  "Gmail messages are now checked with the MailShield Gmail Add-on, which can only read the email you open, after you click Deep Check. You can still upload any email as an .eml file here.";

/** Fixed response for the dormant Gmail routes: no session, database, or Google call. */
export function gmailDisabledResponse() {
  return Response.json(
    { error: GMAIL_INTEGRATION_DISABLED, message: GMAIL_ADDON_NOTICE },
    { status: 410, headers: { "Cache-Control": "no-store" } },
  );
}
