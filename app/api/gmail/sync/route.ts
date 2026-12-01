import { processMailbox } from "@/lib/gmail/monitor";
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
    const result = await processMailbox(user.id, "MANUAL");
    return home(
      request,
      `${result.hasMore ? "sync-partial" : "sync-complete"}-${result.imported}-${result.duplicate}${result.recovered ? "-recovered" : ""}`,
    );
  } catch (error) {
    return operationError(request, error);
  }
}
