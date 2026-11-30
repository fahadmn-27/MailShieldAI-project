import "server-only";
import type { GmailConnection } from "../generated/prisma/client";
import { assertActiveDeepCheck } from "../deep-check/authorization";
import { gmailFor } from "./client";
import { parseGmailMessage } from "./parser";

/*
 * Full-content Gmail access. Every call requires a Deep Check of the same
 * email (lib/deep-check/authorization.ts). Automatic work cannot reach this
 * module: an ESLint rule and tests/tier-boundary.test.ts enforce that.
 */

export async function fetchFullMessage(
  connection: GmailConnection,
  target: { userId: string; emailId: string; gmailMessageId: string },
) {
  await assertActiveDeepCheck(
    target.userId,
    target.emailId,
    "gmail.messages.get(full)",
  );
  const gmail = await gmailFor(connection);
  const { data } = await gmail.users.messages.get({
    userId: "me",
    id: target.gmailMessageId,
    format: "full",
  });
  return parseGmailMessage(data);
}

export async function fetchRawMessage(
  connection: GmailConnection,
  target: { userId: string; emailId: string; gmailMessageId: string },
) {
  await assertActiveDeepCheck(
    target.userId,
    target.emailId,
    "gmail.messages.get(raw)",
  );
  const gmail = await gmailFor(connection);
  const { data } = await gmail.users.messages.get({
    userId: "me",
    id: target.gmailMessageId,
    format: "raw",
  });
  return data.raw ?? null;
}
