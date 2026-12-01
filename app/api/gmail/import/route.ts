import { importLatest20 } from "@/lib/gmail/sync";
import { scheduleBasicAnalysis } from "@/lib/analysis/automatic";
import {
  home,
  operationError,
  requireUserForMutation,
} from "@/lib/route-helpers";
import {
  gmailDisabledResponse,
  gmailIntegrationEnabled,
} from "@/lib/gmail/integration-mode";

export const maxDuration = 300;

export async function POST(request: Request) {
  // Phase 6.5: dormant unless explicitly re-activated (lib/gmail/integration-mode.ts).
  if (!gmailIntegrationEnabled()) return gmailDisabledResponse();
  try {
    const user = await requireUserForMutation(request);
    const result = await importLatest20(user.id);
    if (result.emailIds.length) scheduleBasicAnalysis(user.id, result.emailIds);
    return home(
      request,
      `imported-${result.imported}-duplicates-${result.duplicate}`,
    );
  } catch (error) {
    return operationError(request, error);
  }
}
