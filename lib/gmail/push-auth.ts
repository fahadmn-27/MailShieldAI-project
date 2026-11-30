import { OAuth2Client } from "google-auth-library";

/*
 * Verification of Google-signed OIDC tokens sent by Pub/Sub push
 * subscriptions and Cloud Scheduler jobs. The token must be signed by Google,
 * issued for exactly this endpoint (audience), and belong to the expected
 * service account with a verified email.
 */

type Verify = OAuth2Client["verifyIdToken"];
const verifier = new OAuth2Client();
let testVerifier: Verify | null = null;

/**
 * Tests only: replace Google's signature check with a local one. Refused in
 * production.
 */
export function setGoogleTokenVerifierForTests(verify: Verify | null) {
  if (process.env.NODE_ENV === "production")
    throw new Error("TEST_HOOK_DISABLED_IN_PRODUCTION");
  testVerifier = verify;
}

export async function verifyGoogleOidc(
  authorization: string | null,
  audience: string,
  serviceAccount: string,
  verify: Verify = testVerifier ?? verifier.verifyIdToken.bind(verifier),
) {
  const match = /^Bearer ([A-Za-z0-9._-]+)$/.exec(authorization || "");
  if (!match || !audience || !serviceAccount)
    throw new Error("UNAUTHORIZED_PUSH");
  try {
    const ticket = await verify({ idToken: match[1], audience });
    const payload = ticket.getPayload();
    const nowSeconds = Math.floor(Date.now() / 1000);
    if (
      !payload ||
      // Expiry and issue time are checked here too, not only by the library.
      typeof payload.exp !== "number" ||
      payload.exp <= nowSeconds ||
      (typeof payload.iat === "number" && payload.iat > nowSeconds + 300) ||
      payload.aud !== audience ||
      payload.email !== serviceAccount ||
      payload.email_verified !== true ||
      !["accounts.google.com", "https://accounts.google.com"].includes(
        payload.iss,
      )
    )
      throw new Error("UNAUTHORIZED_PUSH");
  } catch {
    throw new Error("UNAUTHORIZED_PUSH");
  }
}

/** Pub/Sub push authentication (kept for existing callers). */
export const verifyPushAuth = verifyGoogleOidc;
