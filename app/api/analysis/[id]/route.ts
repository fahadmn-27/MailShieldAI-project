import { startDeepCheck } from "@/lib/deep-check/service";
import { markLabelPending, syncEmailLabel } from "@/lib/gmail/labels";
import { operationError, requireUserForMutation } from "@/lib/route-helpers";
import { appOrigin } from "@/lib/server-env";
import { NextResponse } from "next/server";

export const maxDuration = 300;

/**
 * "Analyze" and "Reanalyze" on the email page: a Deep Check limited to the
 * Behavioral AI. The user's click is the authorization for this one email.
 */
export async function POST(
  request: Request,
  context: { params: Promise<{ id: string }> },
) {
  try {
    const user = await requireUserForMutation(request);
    const { id } = await context.params;
    const result = await startDeepCheck(user.id, id, {
      allowUrlSubmission: false,
      allowFileUpload: false,
      behavioral: true,
      playbook: false,
    });
    if (result.behavioral === "FAILED")
      throw new Error(result.behavioralError ?? "AI_ANALYSIS_FAILED");
    if (result.behavioral === "SKIPPED_NO_CONSENT")
      throw new Error("ANALYSIS_CONSENT_REQUIRED");
    if (result.content === "UNAVAILABLE")
      throw new Error("EMAIL_CONTENT_UNAVAILABLE");
    await markLabelPending(id);
    await syncEmailLabel(user.id, id);
    return NextResponse.redirect(
      new URL(`/emails/${id}?notice=analysis-complete`, appOrigin()),
      303,
    );
  } catch (error) {
    return operationError(request, error);
  }
}
