import { disconnectGmail } from "@/lib/gmail/disconnect";
import {
  home,
  operationError,
  requireUserForMutation,
} from "@/lib/route-helpers";

export async function POST(request: Request) {
  try {
    const user = await requireUserForMutation(request);
    await disconnectGmail(user.id);
    return home(request, "gmail-disconnected");
  } catch (error) {
    return operationError(request, error);
  }
}
