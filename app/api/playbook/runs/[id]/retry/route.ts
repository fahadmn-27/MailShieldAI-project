import { after } from "next/server";
import {
  drivePlaybookRun,
  retryPlaybookRun,
} from "@/lib/playbook/orchestrator";
import { playbookError, playbookUser } from "@/lib/playbook/http";

export const runtime = "nodejs";
export const maxDuration = 300;

/** Resumes a failed run from its failed stage; completed stages are kept. */
export async function POST(
  request: Request,
  context: { params: Promise<{ id: string }> },
) {
  try {
    const userId = await playbookUser(request, true);
    const { id } = await context.params;
    const runId = await retryPlaybookRun(userId, id);
    after(async () => {
      try {
        await drivePlaybookRun(runId, Date.now() + 285_000);
      } catch {
        console.error("Playbook run could not be advanced", { runId });
      }
    });
    return Response.json({ runId });
  } catch (error) {
    return playbookError(error);
  }
}
