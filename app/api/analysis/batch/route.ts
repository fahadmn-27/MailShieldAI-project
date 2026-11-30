import { runBasicBatch } from "@/lib/basic/service";
import { runBasic } from "@/lib/tier-context";
import {
  home,
  operationError,
  requireUserForMutation,
} from "@/lib/route-helpers";

export const maxDuration = 300;

/**
 * Bulk analysis is metadata-only (Basic Analysis). Full-content analysis is
 * never run in bulk: a Deep Check is requested per email.
 */
export async function POST(request: Request) {
  try {
    const user = await requireUserForMutation(request);
    const result = await runBasic(() => runBasicBatch(user.id));
    return home(request, `analysis-batch-${result.completed}-${result.failed}`);
  } catch (error) {
    return operationError(request, error);
  }
}
