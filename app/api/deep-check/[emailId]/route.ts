import { NextResponse } from "next/server";
import { after } from "next/server";
import { startDeepCheck } from "@/lib/deep-check/service";
import { drivePlaybookRun } from "@/lib/playbook/orchestrator";
import { markLabelPending, syncEmailLabel } from "@/lib/gmail/labels";
import { operationError, requireUserForMutation } from "@/lib/route-helpers";
import { appOrigin } from "@/lib/server-env";

export const runtime = "nodejs";
export const maxDuration = 300;

/**
 * Starts a Deep Check of one email: the only way MailShield reads an email's
 * body, links, and attachments or sends them to an AI provider. Requires a
 * signed-in, same-origin request from the email's owner.
 */
export async function POST(
  request: Request,
  context: { params: Promise<{ emailId: string }> },
) {
  try {
    const user = await requireUserForMutation(request);
    const { emailId } = await context.params;
    if (!/^[a-z0-9]{10,40}$/i.test(emailId)) throw new Error("EMAIL_NOT_FOUND");
    const json = request.headers
      .get("content-type")
      ?.includes("application/json");
    const body = json
      ? ((await request.json().catch(() => null)) as Record<
          string,
          unknown
        > | null)
      : Object.fromEntries((await request.formData()).entries());
    const flag = (value: unknown) =>
      value === true || value === "on" || value === "true";
    // The Playbook is driven as soon as its run exists, concurrently with
    // the Behavioral AI; after() keeps the work alive past the response.
    let driving: Promise<unknown> | null = null;
    const result = await startDeepCheck(user.id, emailId, {
      allowUrlSubmission: flag(body?.allowUrlSubmission),
      allowFileUpload: flag(body?.allowFileUpload),
      behavioral: true,
      playbook: true,
      onPlaybookStarted: (runId) => {
        driving = drivePlaybookRun(runId, Date.now() + 285_000).catch(() =>
          console.error("Playbook run could not be advanced", { runId }),
        );
      },
    });
    // Update the Gmail label with the new result (only with label consent).
    try {
      await markLabelPending(emailId);
      await syncEmailLabel(user.id, emailId);
    } catch {
      /* retried by the scheduler */
    }
    if (driving) {
      const work = driving;
      after(async () => {
        await work;
      });
    }
    if (json)
      return NextResponse.json({
        authorizationId: result.authorizationId,
        content: result.content,
        behavioral: result.behavioral,
        behavioralError: result.behavioralError,
        playbookRunId: result.playbookRunId,
      });
    const notice = result.playbookRunId
      ? "deep-check-started"
      : result.behavioral === "SKIPPED_NO_CONSENT"
        ? "deep-check-no-ai"
        : result.behavioral === "FAILED"
          ? "deep-check-ai-failed"
          : "deep-check-complete";
    return NextResponse.redirect(
      new URL(`/emails/${emailId}?notice=${notice}`, appOrigin()),
      303,
    );
  } catch (error) {
    // Form posts return to the email page with a clear, safe reason.
    const { emailId } = await context.params;
    const code = error instanceof Error ? error.message : "";
    const known = [
      "GMAIL_NOT_CONNECTED",
      "GMAIL_INTEGRATION_DISABLED",
      "EMAIL_CONTENT_UNAVAILABLE",
      "PLAYBOOK_ACTIVE_LIMIT_REACHED",
      "PLAYBOOK_DAILY_LIMIT_REACHED",
    ];
    if (
      /^[a-z0-9]{10,40}$/i.test(emailId) &&
      !request.headers.get("content-type")?.includes("application/json") &&
      code !== "AUTH_REQUIRED" &&
      code !== "INVALID_ORIGIN" &&
      code !== "EMAIL_NOT_FOUND"
    )
      return NextResponse.redirect(
        new URL(
          `/emails/${emailId}?notice=${known.includes(code) ? code.toLowerCase().replaceAll("_", "-") : "operation-failed"}`,
          appOrigin(),
        ),
        303,
      );
    return operationError(request, error);
  }
}
