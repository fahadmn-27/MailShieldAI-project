import { prisma } from "@/lib/db";
import { integrationStatus } from "@/lib/playbook/integrations/config";
import { playbookError, playbookUser } from "@/lib/playbook/http";

export const runtime = "nodejs";

/** The user's threat-intelligence consent and which integrations are configured (names only). */
export async function GET(request: Request) {
  try {
    const userId = await playbookUser(request, false);
    const user = await prisma.user.findUnique({
      where: { id: userId },
      select: { threatIntelLookupsEnabled: true },
    });
    return Response.json(
      {
        threatIntelLookupsEnabled: Boolean(user?.threatIntelLookupsEnabled),
        integrations: integrationStatus(),
      },
      { headers: { "Cache-Control": "no-store" } },
    );
  } catch (error) {
    return playbookError(error);
  }
}

/**
 * Turns indicator lookups (hashes, IPs, URL hashes sent to VirusTotal,
 * AbuseIPDB, and IPinfo) on or off. Applies to runs started afterwards.
 */
export async function POST(request: Request) {
  try {
    const userId = await playbookUser(request, true);
    const body = (await request.json().catch(() => null)) as {
      threatIntelLookupsEnabled?: unknown;
    } | null;
    if (typeof body?.threatIntelLookupsEnabled !== "boolean")
      throw new Error("INVALID_REQUEST");
    await prisma.user.update({
      where: { id: userId },
      data: { threatIntelLookupsEnabled: body.threatIntelLookupsEnabled },
    });
    return Response.json({
      threatIntelLookupsEnabled: body.threatIntelLookupsEnabled,
    });
  } catch (error) {
    return playbookError(error);
  }
}
