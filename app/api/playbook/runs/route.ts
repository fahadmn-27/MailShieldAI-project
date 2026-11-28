import { after } from "next/server";
import {
  drivePlaybookRun,
  startPlaybookRun,
} from "@/lib/playbook/orchestrator";
import { playbookError, playbookUser } from "@/lib/playbook/http";

export const runtime = "nodejs";
export const maxDuration = 300;

/** Starts (or returns the active) Playbook investigation for one of the user's emails. */
export async function POST(request: Request) {
  try {
    const userId = await playbookUser(request, true);
    const body = (await request.json().catch(() => null)) as {
      emailId?: unknown;
    } | null;
    const emailId = typeof body?.emailId === "string" ? body.emailId : "";
    if (!/^[a-z0-9]{10,40}$/i.test(emailId)) throw new Error("INVALID_REQUEST");
    const { run, created } = await startPlaybookRun(userId, emailId, "USER");
    // Progress continues after the response; the maintenance worker resumes anything left over.
    after(async () => {
      try {
        await drivePlaybookRun(run.id, Date.now() + 240_000);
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
