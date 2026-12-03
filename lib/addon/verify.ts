import "server-only";
import { OAuth2Client } from "google-auth-library";

/*
 * Phase 6.5: authenticating Gmail Add-on requests (HTTP runtime).
 *
 * 1. Every request must carry Google's signed system ID token
 *    (Authorization: Bearer), whose audience is one of our configured add-on
 *    endpoint URLs and whose email is the add-on's Google service account.
 * 2. The user is identified only by the signed user ID token in the event
 *    (audience: the add-on's OAuth client ID); never by request fields.
 * Tokens are verified against Google's public keys and never stored or logged.
 */

export type AddonEvent = {
  commonEventObject?: { hostApp?: string; platform?: string };
  authorizationEventObject?: {
    userOAuthToken?: string;
    userIdToken?: string;
    systemIdToken?: string;
    authorizedScopes?: string[];
  };
  gmail?: { messageId?: string; threadId?: string; accessToken?: string };
};

export type AddonUser = { sub: string; email: string | null };

const verifier = new OAuth2Client();
const GOOGLE_ISSUERS = ["accounts.google.com", "https://accounts.google.com"];

/** Verifies a Google-signed ID token's signature, expiry, issuer, and audience. */
async function verifyIdToken(
  idToken: string,
  audience: string | string[],
  certs?: Record<string, string>,
) {
  const keys = certs ?? (await verifier.getFederatedSignonCertsAsync()).certs;
  const ticket = await verifier.verifySignedJwtWithCertsAsync(
    idToken,
    keys,
    audience,
    GOOGLE_ISSUERS,
  );
  return ticket.getPayload();
}

export function addonConfig(
  env: Record<string, string | undefined> = process.env,
) {
  const audiences = (env.ADDON_AUDIENCES ?? "")
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
  return {
    configured: Boolean(
      env.ADDON_SERVICE_ACCOUNT && env.ADDON_CLIENT_ID && audiences.length,
    ),
    serviceAccount: env.ADDON_SERVICE_ACCOUNT ?? "",
    clientId: env.ADDON_CLIENT_ID ?? "",
    audiences,
    /** Tests only: verification keys (never read from the environment). */
    certs: undefined as Record<string, string> | undefined,
  };
}

/** Throws ADDON_UNAUTHORIZED unless Google signed this request for us. */
export async function verifyGoogleRequest(
  authorization: string | null,
  config = addonConfig(),
) {
  if (!config.configured) throw new Error("ADDON_NOT_CONFIGURED");
  if (!authorization?.startsWith("Bearer "))
    throw new Error("ADDON_UNAUTHORIZED");
  try {
    const payload = await verifyIdToken(
      authorization.slice(7),
      config.audiences,
      config.certs,
    );
    if (!payload?.email_verified || payload.email !== config.serviceAccount)
      throw new Error("ADDON_UNAUTHORIZED");
  } catch {
    throw new Error("ADDON_UNAUTHORIZED");
  }
}

/** The Google account using the add-on, from the signed user ID token. */
export async function verifyAddonUser(
  event: AddonEvent,
  config = addonConfig(),
): Promise<AddonUser> {
  const idToken = event.authorizationEventObject?.userIdToken;
  if (!idToken) throw new Error("ADDON_USER_UNKNOWN");
  try {
    if (!config.clientId) throw new Error("ADDON_USER_UNKNOWN");
    const payload = await verifyIdToken(idToken, config.clientId, config.certs);
    if (!payload?.sub) throw new Error("ADDON_USER_UNKNOWN");
    return {
      sub: payload.sub,
      email: payload.email_verified ? (payload.email ?? null) : null,
    };
  } catch {
    throw new Error("ADDON_USER_UNKNOWN");
  }
}

export const USERINFO_EMAIL_SCOPE =
  "https://www.googleapis.com/auth/userinfo.email";

/** The narrow scopes the add-on needs for a Deep Check (all in the manifest). */
export const ADDON_REQUIRED_SCOPES = [
  "https://www.googleapis.com/auth/gmail.addons.execute",
  "https://www.googleapis.com/auth/gmail.addons.current.message.action",
  USERINFO_EMAIL_SCOPE,
];

/**
 * Google includes the signed user ID token only when the user granted the
 * email-address scope. Without it the user cannot be identified, so Google's
 * permission prompt is shown again instead of an error (granular consent).
 */
export function identityScopeMissing(event: AddonEvent) {
  return !event.authorizationEventObject?.userIdToken;
}

export function missingScopes(event: AddonEvent) {
  const granted = event.authorizationEventObject?.authorizedScopes;
  // Older (non-granular) events omit the list; Google then granted the
  // deployment's scopes as a whole.
  if (!granted) return [];
  return ADDON_REQUIRED_SCOPES.filter((scope) => !granted.includes(scope));
}
