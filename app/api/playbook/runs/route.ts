import { after } from "next/server";
import {
  drivePlaybookRun,
  latestPlaybookRunForEmail,
  startPlaybookRun,
} from "@/lib/playbook/orchestrator";
import { presentRun } from "@/lib/investigation/view";
import { createDeepCheckAuthorization } from "@/lib/deep-check/authorization";
import { playbookError, playbookUser } from "@/lib/playbook/http";

export const runtime = "nodejs";
export const maxDuration = 300;

/** Starts (or returns the active) Playbook investigation for one of the user's emails. */
export async function POST(request: Request) {
  try {
    const userId = await playbookUser(request, true);
    const body = (await request.json().catch(() => null)) as {
      emailId?: unknown;
      allowUrlSubmission?: unknown;
      allowFileUpload?: unknown;
    } | null;
    const emailId = typeof body?.emailId === "string" ? body.emailId : "";
    if (!/^[a-z0-9]{10,40}$/i.test(emailId)) throw new Error("INVALID_REQUEST");
    // Starting an investigation is a Deep Check of this one email. Submitting
    // full URLs or uploading files needs explicit consent for this check.
    const authorization = await createDeepCheckAuthorization(
      userId,
      emailId,
      {
        allowUrlSubmission: body?.allowUrlSubmission === true,
        allowFileUpload: body?.allowFileUpload === true,
      },
      "PLAYBOOK_ONLY",
    );
    const { run, created } = await startPlaybookRun(
      userId,
      emailId,
      "USER",
      undefined,
      { authorizationId: authorization.id },
    );
    // Progress continues after the response; the maintenance worker resumes anything left over.
    after(async () => {
      try {
        await drivePlaybookRun(run.id, Date.now() + 285_000);
      } catch {
        console.error("Playbook run could not be advanced", { runId: run.id });
      }
    });
    return Response.json(
      { runId: run.id, created },
      { status: created ? 201 : 200 },
    );
  } catch (error) {
    return playbookError(error);
  }
}

/** The newest investigation of one of the user's emails, so a page can resume it. */
export async function GET(request: Request) {
  try {
    const userId = await playbookUser(request, false);
    const emailId = new URL(request.url).searchParams.get("emailId") ?? "";
    if (!/^[a-z0-9]{10,40}$/i.test(emailId)) throw new Error("INVALID_REQUEST");
    const run = await latestPlaybookRunForEmail(userId, emailId);
    return Response.json(
      { run: run ? presentRun(run) : null },
      { headers: { "Cache-Control": "no-store" } },
    );
  } catch (error) {
    return playbookError(error);
  }
}
