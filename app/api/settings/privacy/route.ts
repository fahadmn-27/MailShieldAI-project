import { after, NextResponse } from "next/server";
import { prisma } from "@/lib/db";
import { removeMailShieldLabels, syncPendingLabels } from "@/lib/gmail/labels";
import { hasModifyScope } from "@/lib/gmail/monitor-core";
import { LABEL_PENDING_UPDATE } from "@/lib/gmail/label-core";
import { gmailIntegrationEnabled } from "@/lib/gmail/integration-mode";
import { runBasic } from "@/lib/tier-context";
import {
  home,
  operationError,
  requireUserForMutation,
} from "@/lib/route-helpers";
import { appOrigin } from "@/lib/server-env";

export const maxDuration = 300;

/**
 * Separate privacy consents (Phase 6.3):
 * - lookups: send sender IP and domain to reputation services (Basic) and
 *   indicators in Deep Checks.
 * - labels: one-time opt-in for MailShield labels in Gmail (needs the Gmail
 *   modify permission, requested from Google if missing).
 * - labels-remove: turn labels off and remove MailShield's labels from Gmail.
 * AI processing and monitoring keep their own controls.
 */
export async function POST(request: Request) {
  try {
    const user = await requireUserForMutation(request);
    const form = await request.formData();
    const setting = form.get("setting");
    const enabled = form.get("enabled") === "on";
    if (setting === "lookups") {
      await prisma.user.update({
        where: { id: user.id },
        data: { threatIntelLookupsEnabled: enabled },
      });
      return home(request, enabled ? "lookups-enabled" : "lookups-disabled");
    }
    // Phase 6.5: Gmail labels are dormant with the website Gmail integration.
    if (setting === "labels" && !gmailIntegrationEnabled())
      return home(request, "gmail-addon-only");
    const connection = await prisma.gmailConnection.findUnique({
      where: { userId: user.id },
    });
    if (!connection || connection.status !== "CONNECTED")
      throw new Error("GMAIL_NOT_CONNECTED");
    if (setting === "labels" && enabled) {
      // The Gmail permission for labels is asked from Google first.
      if (!hasModifyScope(connection.grantedScopes))
        return NextResponse.redirect(
          new URL("/api/gmail/upgrade", appOrigin()),
          303,
        );
      await prisma.gmailConnection.update({
        where: { id: connection.id },
        data: { labelsEnabled: true },
      });
      await prisma.storedEmail.updateMany({
        where: { userId: user.id, gmailMessageId: { not: null } },
        data: LABEL_PENDING_UPDATE,
      });
      after(async () => {
        try {
          await runBasic(() =>
            syncPendingLabels(user.id, { deadline: Date.now() + 240_000 }),
          );
        } catch {
          console.error("Gmail label sync failed after opt-in");
        }
      });
      return home(request, "labels-enabled");
    }
    if (setting === "labels" || setting === "labels-remove") {
      await prisma.gmailConnection.update({
        where: { id: connection.id },
        data: { labelsEnabled: false },
      });
      if (setting === "labels-remove")
        after(async () => {
          try {
            await runBasic(() =>
              removeMailShieldLabels(user.id, {
                deadline: Date.now() + 240_000,
              }),
            );
          } catch {
            console.error("Gmail label removal failed");
          }
        });
      return home(
        request,
        setting === "labels-remove" ? "labels-removed" : "labels-disabled",
      );
    }
    throw new Error("INVALID_REQUEST");
  } catch (error) {
    return operationError(request, error);
  }
}
