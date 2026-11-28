import { cancelPlaybookRun } from "@/lib/playbook/orchestrator";
import { playbookError, playbookUser } from "@/lib/playbook/http";

export const runtime = "nodejs";

export async function POST(
  request: Request,
  context: { params: Promise<{ id: string }> },
) {
  try {
    const userId = await playbookUser(request, true);
    const { id } = await context.params;
    return Response.json({ runId: await cancelPlaybookRun(userId, id) });
  } catch (error) {
    return playbookError(error);
  }
}
