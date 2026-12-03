import { NextResponse, after } from "next/server";
import {
  USERINFO_EMAIL_SCOPE,
  identityScopeMissing,
  verifyAddonUser,
  verifyGoogleRequest,
  type AddonEvent,
} from "@/lib/addon/verify";
import { handleOpen, handleStart, handleStatus } from "@/lib/addon/service";
import { card, requestScopes } from "@/lib/addon/cards";

export const runtime = "nodejs";
export const maxDuration = 300;

/*
 * Phase 6.5: the Gmail Add-on's HTTP endpoints (open, start, status).
 * Callers are authenticated by Google's signed system ID token, and users by
 * the signed user ID token in the event; nothing in the request body is
 * trusted for identity. Tokens and email content are never logged.
 */

const MAX_EVENT_BYTES = 256 * 1024;

const SAFE_MESSAGES: Record<string, string> = {
  ADDON_USER_UNKNOWN:
    "MailShield could not confirm your Google account. Reopen the add-on and try again.",
  ADDON_NO_MESSAGE: "Open an email first, then choose Deep Check.",
  ADDON_TOKEN_REJECTED:
    "Google did not accept the add-on's sign-in. Reload Gmail and try again.",
  ADDON_TOKEN_EXPIRED:
    "Gmail's permission for this email has expired (it lasts only a few minutes). Reopen the email and click Send and analyze again.",
  ADDON_MESSAGE_FORBIDDEN:
    "Gmail allows access only to the email you have open. Open the email you want to check and try again.",
  ADDON_SCOPE_MISSING:
    "The add-on does not have permission to read this email. Reopen the email and accept the permission prompt.",
  ADDON_PERMISSION_DENIED:
    "Gmail refused access to this email. Reopen it and try again.",
  ADDON_MESSAGE_NOT_FOUND: "This email is no longer available in Gmail.",
  ADDON_GMAIL_TIMEOUT:
    "Gmail took too long to provide this email. Try again; for a very large email, download it as .eml and upload it on the MailShield website.",
  ADDON_GMAIL_UNAVAILABLE:
    "Gmail is temporarily unavailable. Try again in a minute.",
  ADDON_MESSAGE_UNAVAILABLE:
    "Gmail could not provide this email. Download it as .eml and upload it on the MailShield website instead.",
  DAILY_ANALYSIS_LIMIT_REACHED:
    "You have reached today's Deep Check limit. Try again tomorrow.",
  PLAYBOOK_ACTIVE_LIMIT_REACHED:
    "Another investigation is still running. Try again in a minute.",
  PLAYBOOK_DAILY_LIMIT_REACHED:
    "You have reached today's investigation limit. Try again tomorrow.",
  INVALID_EML_FILE: "MailShield could not read this email's format.",
};

const handlers = { open: true, start: true, status: true } as const;

export async function POST(
  request: Request,
  context: { params: Promise<{ action: string }> },
) {
  const { action } = await context.params;
  if (!(action in handlers))
    return NextResponse.json({ error: "NOT_FOUND" }, { status: 404 });
  try {
    await verifyGoogleRequest(request.headers.get("authorization"));
  } catch (error) {
    const code = error instanceof Error ? error.message : "";
    return code === "ADDON_NOT_CONFIGURED"
      ? NextResponse.json({ error: "NOT_CONFIGURED" }, { status: 503 })
      : NextResponse.json({ error: "UNAUTHORIZED" }, { status: 401 });
  }
  const length = Number(request.headers.get("content-length") ?? 0);
  if (length > MAX_EVENT_BYTES)
    return NextResponse.json({ error: "TOO_LARGE" }, { status: 413 });
  const text = await request.text();
  if (Buffer.byteLength(text) > MAX_EVENT_BYTES)
    return NextResponse.json({ error: "TOO_LARGE" }, { status: 413 });
  let event: AddonEvent;
  try {
    event = JSON.parse(text) as AddonEvent;
  } catch {
    return NextResponse.json({ error: "BAD_REQUEST" }, { status: 400 });
  }
  // Granular consent: without the email-address scope there is no user ID
  // token, so ask Google to show the permission prompt again.
  if (identityScopeMissing(event))
    return NextResponse.json(requestScopes([USERINFO_EMAIL_SCOPE], "identity"));
  try {
    const user = await verifyAddonUser(event);
    const body =
      action === "open"
        ? await handleOpen(event, user)
        : action === "start"
          ? await handleStart(event, user, (work) => after(work))
          : await handleStatus(event, user);
    return NextResponse.json(body);
  } catch (error) {
    const code = error instanceof Error ? error.message : "UNKNOWN";
    const message = SAFE_MESSAGES[code];
    if (!message)
      console.error("Gmail Add-on request failed", {
        action,
        // Only our own error codes; other messages may quote data.
        code: /^[A-Z0-9_]{1,60}$/.test(code) ? code : "INTERNAL",
      });
    return NextResponse.json(
      card("MailShield", [
        message ?? "Something went wrong. Please try again later.",
      ]),
    );
  }
}
