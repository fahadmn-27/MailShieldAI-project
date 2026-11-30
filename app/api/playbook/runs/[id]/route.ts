import { getPlaybookRunForUser } from "@/lib/playbook/orchestrator";
import { playbookError, playbookUser } from "@/lib/playbook/http";
import { presentRun } from "@/lib/investigation/view";

export const runtime = "nodejs";

/**
 * Owner-only run status for the browser: stages, tools, verified evidence,
 * coverage gaps, and proposed actions. The agent's raw model text and tool
 * arguments are removed by presentRun.
 */
export async function GET(
  request: Request,
  context: { params: Promise<{ id: string }> },
) {
  try {
    const userId = await playbookUser(request, false);
    const { id } = await context.params;
    const run = await getPlaybookRunForUser(userId, id);
    if (!run) throw new Error("PLAYBOOK_RUN_NOT_FOUND");
    return Response.json(presentRun(run), {
      headers: { "Cache-Control": "no-store" },
    });
  } catch (error) {
    return playbookError(error);
  }
}
