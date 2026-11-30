import "server-only";
import { auth } from "@/auth";
import { requireSameOrigin } from "../authorization";
import { appOrigin } from "../server-env";
import { playbookEnabled } from "./orchestrator";

const STATUS: Record<string, number> = {
  PLAYBOOK_DISABLED: 404,
  AUTH_REQUIRED: 401,
  INVALID_ORIGIN: 403,
  INVALID_REQUEST: 400,
  EMAIL_NOT_FOUND: 404,
  PLAYBOOK_RUN_NOT_FOUND: 404,
  PLAYBOOK_ACTIVE_LIMIT_REACHED: 429,
  PLAYBOOK_RUN_NOT_RETRYABLE: 409,
  PLAYBOOK_RUN_NOT_ACTIVE: 409,
  ACTION_NOT_FOUND: 404,
  ACTION_ALREADY_DECIDED: 409,
  DEEP_CHECK_AUTHORIZATION_REQUIRED: 403,
  DEEP_CHECK_AUTHORIZATION_USED: 409,
};

/** Signed-in user for Playbook routes; mutations also require a same-origin request. */
export async function playbookUser(request: Request, mutation: boolean) {
  if (!playbookEnabled()) throw new Error("PLAYBOOK_DISABLED");
  if (mutation) requireSameOrigin(request, appOrigin());
  const session = await auth();
  if (!session?.user.id) throw new Error("AUTH_REQUIRED");
  return session.user.id;
}

/** Only known error codes are returned; anything else is a generic failure. */
export function playbookError(error: unknown) {
  const code = error instanceof Error ? error.message : "";
  const status = STATUS[code];
  return status
    ? Response.json({ error: code }, { status })
    : Response.json({ error: "PLAYBOOK_OPERATION_FAILED" }, { status: 500 });
}
