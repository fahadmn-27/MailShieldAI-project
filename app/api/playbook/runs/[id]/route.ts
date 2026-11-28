import { getPlaybookRunForUser } from "@/lib/playbook/orchestrator";
import { playbookError, playbookUser } from "@/lib/playbook/http";

export const runtime = "nodejs";

/** Owner-only run status: stages, actions, evidence, coverage gaps, and audit trail. */
export async function GET(
  request: Request,
  context: { params: Promise<{ id: string }> },
) {
  try {
    const userId = await playbookUser(request, false);
    const { id } = await context.params;
    const run = await getPlaybookRunForUser(userId, id);
    if (!run) throw new Error("PLAYBOOK_RUN_NOT_FOUND");
    return Response.json(run, { headers: { "Cache-Control": "no-store" } });
  } catch (error) {
    return playbookError(error);
  }
}
