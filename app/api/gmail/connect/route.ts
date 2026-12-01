import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { beginOAuth, OAUTH_COOKIE } from "@/lib/gmail/oauth";
import { appOrigin } from "@/lib/server-env";
import {
  gmailDisabledResponse,
  gmailIntegrationEnabled,
} from "@/lib/gmail/integration-mode";

export async function GET() {
  // Phase 6.5: dormant unless explicitly re-activated (lib/gmail/integration-mode.ts).
  if (!gmailIntegrationEnabled()) return gmailDisabledResponse();
  const session = await auth();
  if (!session?.user.id)
    return NextResponse.redirect(
      new URL("/?notice=sign-in-required", appOrigin()),
    );
  const { url, cookie } = beginOAuth(session.user.id);
  const response = NextResponse.redirect(url);
  response.cookies.set(OAUTH_COOKIE, cookie, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/api/gmail",
    maxAge: 600,
  });
  return response;
}
