/*
 * Phase 6.5 diagnostics for the Gmail Add-on. Logs only:
 * - the names of the Google permission scopes MailShield asks for, and why;
 * - the type (format) and HTTP status of each Gmail API request.
 * Never tokens, email addresses, Gmail message IDs, headers, bodies,
 * attachment contents or authorization payloads: every value is checked
 * against a fixed list or pattern before it is logged.
 */

/**
 * Exactly the three scopes of the approved add-on deployment
 * (addon/deployment.template.json; a test keeps them in sync). Any other
 * value is never logged, only counted.
 */
export const LOGGABLE_SCOPES: readonly string[] = [
  "https://www.googleapis.com/auth/gmail.addons.execute",
  "https://www.googleapis.com/auth/gmail.addons.current.message.action",
  "https://www.googleapis.com/auth/userinfo.email",
];
const FORMATS = ["metadata", "raw", "full"] as const;
const REASONS = ["identity", "start", "start-gmail-denied"] as const;

export type ScopeRequestReason = (typeof REASONS)[number];

export function logScopeRequest(reason: ScopeRequestReason, scopes: string[]) {
  console.info("Gmail Add-on permission requested", {
    reason: REASONS.includes(reason) ? reason : "other",
    scopes: LOGGABLE_SCOPES.filter((scope) => scopes.includes(scope)),
    unlisted: scopes.filter((scope) => !LOGGABLE_SCOPES.includes(scope)).length,
  });
}

/** query is "format=metadata" etc.; status is the HTTP status or an error code. */
export function logGmailRequest(query: string, status: number | string) {
  const format = FORMATS.find((item) => query === `format=${item}`) ?? "other";
  console.info("Gmail Add-on Gmail API request", {
    format,
    status:
      typeof status === "number"
        ? Math.trunc(status)
        : /^ADDON_[A-Z_]{1,40}$/.test(status)
          ? status
          : "ERROR",
  });
}
