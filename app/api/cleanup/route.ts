import { cleanupExpiredEmails } from "@/lib/cleanup";
import { safeEqual } from "@/lib/token-crypto";

export const runtime = "nodejs";

/**
 * Deletes expired emails, their reports and attachments metadata, and their
 * encrypted raw messages. Accepts CLEANUP_SECRET (manual POST) or CRON_SECRET
 * (Vercel Cron sends `Authorization: Bearer $CRON_SECRET` with a GET).
 */
function authorized(request: Request) {
  const bearer =
    request.headers.get("authorization")?.replace(/^Bearer\s+/i, "") || "";
  if (!bearer) return false;
  return [process.env.CLEANUP_SECRET, process.env.CRON_SECRET].some((secret) =>
    Boolean(secret && safeEqual(bearer, secret)),
  );
}

async function run(request: Request) {
  if (!process.env.CLEANUP_SECRET && !process.env.CRON_SECRET)
    return Response.json(
      { error: "Cleanup is not configured." },
      { status: 503 },
    );
  if (!authorized(request))
    return Response.json({ error: "Unauthorized." }, { status: 401 });
  const result = await cleanupExpiredEmails();
  return Response.json({
    deleted: result.count,
    rawMessagesDeleted: result.rawMessages,
  });
}

export const GET = run;
export const POST = run;
