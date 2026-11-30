import { computeRiskAssessment } from "@/lib/risk/service";
import { playbookError, playbookUser } from "@/lib/playbook/http";

export const runtime = "nodejs";

/**
 * Owner-only correlated risk assessment for one email. Deterministic and
 * free: it reads the engines' stored results and calls no external service.
 */
export async function GET(
  request: Request,
  context: { params: Promise<{ emailId: string }> },
) {
  try {
    const userId = await playbookUser(request, false);
    const { emailId } = await context.params;
    if (!/^[a-z0-9]{10,40}$/i.test(emailId)) throw new Error("INVALID_REQUEST");
    const result = await computeRiskAssessment(userId, emailId);
    return Response.json(result, { headers: { "Cache-Control": "no-store" } });
  } catch (error) {
    return playbookError(error);
  }
}
