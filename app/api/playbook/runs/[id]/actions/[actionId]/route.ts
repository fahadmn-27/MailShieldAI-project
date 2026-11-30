import { decidePlaybookAction } from "@/lib/playbook/orchestrator";
import { playbookError, playbookUser } from "@/lib/playbook/http";

export const runtime = "nodejs";

/**
 * Records the user's approval or rejection of a recommended action. Nothing
 * is executed: MailShield has no automatic response actions, and recording an
 * approval does not block, delete, or change anything.
 */
export async function POST(
  request: Request,
  context: { params: Promise<{ id: string; actionId: string }> },
) {
  try {
    const userId = await playbookUser(request, true);
    const { id, actionId } = await context.params;
    const body = (await request.json().catch(() => null)) as {
      decision?: unknown;
      confirmed?: unknown;
    } | null;
    if (
      !/^a\d{1,3}$/.test(actionId) ||
      (body?.decision !== "APPROVED" && body?.decision !== "DECLINED") ||
      // Approval needs an explicit confirmation step in the interface.
      (body.decision === "APPROVED" && body.confirmed !== true)
    )
      throw new Error("INVALID_REQUEST");
    return Response.json(
      await decidePlaybookAction(userId, id, actionId, body.decision),
    );
  } catch (error) {
    return playbookError(error);
  }
}
