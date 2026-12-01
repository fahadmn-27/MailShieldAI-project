import "server-only";
import { prisma } from "../db";
import { decryptSecret, encryptSecret } from "../token-crypto";

/*
 * Phase 6.5: linking a Google account that uses the Gmail Add-on to a
 * MailShield account. The add-on shows a "Connect to MailShield" link holding
 * a sealed, 10-minute nonce with the Google account ID (sub). The website
 * links only if the signed-in user's own Google sign-in has the same sub, and
 * only after the user confirms. Linking someone else's mailbox is impossible.
 */

const NONCE_TTL_MS = 10 * 60_000;

export function createLinkNonce(sub: string, email: string | null) {
  return encryptSecret(
    JSON.stringify({
      purpose: "gmail-addon-link",
      sub,
      email,
      exp: Date.now() + NONCE_TTL_MS,
    }),
  );
}

export function readLinkNonce(nonce: string) {
  let payload: {
    purpose?: string;
    sub?: string;
    email?: string | null;
    exp?: number;
  };
  try {
    payload = JSON.parse(decryptSecret(nonce));
  } catch {
    throw new Error("ADDON_LINK_INVALID");
  }
  if (payload.purpose !== "gmail-addon-link" || !payload.sub)
    throw new Error("ADDON_LINK_INVALID");
  if (!payload.exp || payload.exp < Date.now())
    throw new Error("ADDON_LINK_EXPIRED");
  return { sub: payload.sub, email: payload.email ?? null };
}

/** The signed-in user's Google account ID (from website sign-in). */
export async function googleSubFor(userId: string) {
  const account = await prisma.account.findFirst({
    where: { userId, provider: "google" },
    select: { providerAccountId: true },
  });
  return account?.providerAccountId ?? null;
}

export async function linkAddon(userId: string, nonce: string) {
  const { sub, email } = readLinkNonce(nonce);
  if ((await googleSubFor(userId)) !== sub)
    throw new Error("ADDON_LINK_ACCOUNT_MISMATCH");
  const user = await prisma.user.findUniqueOrThrow({
    where: { id: userId },
    select: { email: true },
  });
  return prisma.gmailAddonLink.upsert({
    where: { googleSub: sub },
    create: { userId, googleSub: sub, email: email ?? user.email ?? "" },
    update: {
      userId,
      email: email ?? user.email ?? "",
      revokedAt: null,
      createdAt: new Date(),
    },
  });
}

/** The MailShield user linked to this Google account, if the link is active. */
export async function linkedUserFor(sub: string) {
  const link = await prisma.gmailAddonLink.findUnique({
    where: { googleSub: sub },
  });
  if (!link || link.revokedAt) return null;
  // The link holds only while the user still signs in with that Google account.
  if ((await googleSubFor(link.userId)) !== sub) return null;
  return link.userId;
}

export async function unlinkAddon(userId: string) {
  await prisma.gmailAddonLink.updateMany({
    where: { userId, revokedAt: null },
    data: { revokedAt: new Date() },
  });
}
