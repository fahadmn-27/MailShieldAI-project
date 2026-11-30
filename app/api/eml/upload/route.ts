import { storeEmlUpload } from "@/lib/eml";
import { scheduleBasicAnalysis } from "@/lib/analysis/automatic";
import {
  home,
  operationError,
  requireUserForMutation,
} from "@/lib/route-helpers";

export const maxDuration = 300;

export async function POST(request: Request) {
  try {
    const user = await requireUserForMutation(request);
    const form = await request.formData();
    const file = form.get("eml");
    if (!(file instanceof File)) throw new Error("INVALID_EML_FILE");
    const stored = await storeEmlUpload(user.id, file);
    scheduleBasicAnalysis(user.id, [stored.id]);
    return home(request, "eml-uploaded");
  } catch (error) {
    return operationError(request, error);
  }
}
