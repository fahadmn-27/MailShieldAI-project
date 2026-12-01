import { NextResponse } from "next/server";
import {
  monitoringConfig,
  processNotification,
  safeCode,
} from "@/lib/gmail/monitor";
import { PUSH_BODY_LIMIT, decodePush } from "@/lib/gmail/monitor-core";
import { verifyPushAuth } from "@/lib/gmail/push-auth";
import {
  gmailDisabledResponse,
  gmailIntegrationEnabled,
} from "@/lib/gmail/integration-mode";

export const runtime = "nodejs";
export const maxDuration = 300;

/*
 * Gmail push endpoint (Pub/Sub push subscription).
 * - Rejects oversized bodies before reading them (413).
 * - Accepts only a Google-signed OIDC token for this endpoint and the
 *   configured service account (401), from the configured subscription (400).
 * - Acknowledges (2xx) every outcome that a retry would not change, including
 *   unknown or disconnected mailboxes, duplicates, and deferred pushes, so
 *   Pub/Sub does not redeliver them. Only transient failures return 503,
 *   which makes Pub/Sub retry with its backoff.
 * The handler is metadata-only: it can never read email content or start a
 * Deep Check.
 */
export async function POST(request: Request) {
  // Phase 6.5: dormant unless explicitly re-activated (lib/gmail/integration-mode.ts).
  if (!gmailIntegrationEnabled()) return gmailDisabledResponse();
  const config = monitoringConfig();
  if (!config.configured) return new NextResponse(null, { status: 503 });
  if (
    process.env.NODE_ENV === "production" &&
    new URL(request.url).protocol !== "https:"
  )
    return new NextResponse(null, { status: 403 });
  const declared = Number(request.headers.get("content-length") ?? "0");
  if (Number.isFinite(declared) && declared > PUSH_BODY_LIMIT)
    return new NextResponse(null, { status: 413 });
  try {
    await verifyPushAuth(
      request.headers.get("authorization"),
      config.audience,
      config.serviceAccount,
    );
  } catch {
    return new NextResponse(null, { status: 401 });
  }
  let notification;
  try {
    if (!request.headers.get("content-type")?.includes("application/json"))
      throw new Error("INVALID_PUSH");
    const text = await request.text();
    if (text.length > PUSH_BODY_LIMIT)
      return new NextResponse(null, { status: 413 });
    notification = decodePush(JSON.parse(text), config.subscription);
  } catch {
    return new NextResponse(null, { status: 400 });
  }
  try {
    const status = await processNotification(
      notification.pubsubId,
      notification.mailbox,
      notification.historyId,
      notification.publishTime,
    );
    return NextResponse.json({ status });
  } catch (error) {
    // Log the code only; never request data.
    console.error("Gmail push processing failed", { code: safeCode(error) });
    return new NextResponse(null, { status: 503 });
  }
}
