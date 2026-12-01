import { auth, signIn } from "@/auth";
import { CONTENT_COLUMNS_OMIT } from "@/lib/email-content-core";
import { missingConfiguration } from "@/lib/server-env";
import { prisma } from "@/lib/db";
import { SetupRequired } from "@/components/setup-required";
import { RealWorkspace } from "@/components/real-workspace";
import { monitoringStatusFor } from "@/lib/gmail/monitor";
import { labelStatusFor } from "@/lib/gmail/labels";
import { analysisProviderConfigured } from "@/lib/analysis/provider-config";

export const dynamic = "force-dynamic";
export const maxDuration = 300;
export default async function Page({
  searchParams,
}: {
  searchParams: Promise<{ notice?: string }>;
}) {
  const missing = missingConfiguration();
  if (missing.length) return <SetupRequired missing={missing} />;
  const session = await auth();
  if (!session?.user.id)
    return (
      <main className="entry-shell">
        <section className="entry-card">
          <span className="brand-mark">MS</span>
          <p className="eyebrow">MAILSHIELD AI · PHASE 4</p>
          <h1>Private email security workspace</h1>
          <p>
            Sign in with Google to create your private MailShield account. To
            check a Gmail message, use the MailShield Gmail Add-on: it reads one
            email only when you ask it to.
          </p>
          <form
            action={async () => {
              "use server";
              await signIn("google", { redirectTo: "/" });
            }}
          >
            <button className="button primary" type="submit">
              Sign in with Google
            </button>
          </form>
          <a className="text-link" href="/demo">
            Explore the fictional demo instead
          </a>
          <p className="section-caption">
            Signing in shares only your basic Google identity. It does not grant
            access to Gmail. MailShield never reads your inbox.
          </p>
        </section>
      </main>
    );
  const [
    connection,
    emails,
    total,
    userSettings,
    analyzed,
    pending,
    failed,
    flagged,
    notifications,
    dailyUsage,
    totalUsage,
    latestSyncRun,
    latestPush,
  ] = await Promise.all([
    prisma.gmailConnection.findUnique({ where: { userId: session.user.id } }),
    prisma.storedEmail.findMany({
      where: { userId: session.user.id, expiresAt: { gt: new Date() } },
      orderBy: { receivedAt: "desc" },
      take: 50,
      omit: CONTENT_COLUMNS_OMIT,
      include: {
        attachments: true,
        reports: { orderBy: { version: "desc" }, take: 1 },
        basicAssessments: {
          orderBy: { createdAt: "desc" },
          take: 1,
          select: { classification: true, score: true, level: true },
        },
        playbookRuns: {
          // Newest first, for the Deep Check state (lib/deep-check-state).
          orderBy: { createdAt: "desc" },
          take: 5,
          select: { status: true, verdictAt: true, activeKey: true },
        },
      },
    }),
    prisma.storedEmail.count({
      where: { userId: session.user.id, expiresAt: { gt: new Date() } },
    }),
    prisma.user.findUnique({
      where: { id: session.user.id },
      select: {
        analysisEnabled: true,
        dailyAnalysisLimit: true,
        threatIntelLookupsEnabled: true,
      },
    }),
    prisma.storedEmail.count({
      where: {
        userId: session.user.id,
        expiresAt: { gt: new Date() },
        processingStatus: { in: ["COMPLETED", "NEEDS_REVIEW"] },
      },
    }),
    prisma.storedEmail.count({
      where: {
        userId: session.user.id,
        expiresAt: { gt: new Date() },
        processingStatus: { in: ["QUEUED", "ANALYZING"] },
      },
    }),
    prisma.storedEmail.count({
      where: {
        userId: session.user.id,
        expiresAt: { gt: new Date() },
        processingStatus: "FAILED",
      },
    }),
    prisma.storedEmail.count({
      where: {
        userId: session.user.id,
        expiresAt: { gt: new Date() },
        reports: { some: { severity: { in: ["MEDIUM", "HIGH"] } } },
      },
    }),
    prisma.notification.findMany({
      where: { userId: session.user.id },
      orderBy: { createdAt: "desc" },
      take: 50,
      include: { storedEmail: { select: { subject: true } } },
    }),
    prisma.analysisUsage.aggregate({
      where: {
        userId: session.user.id,
        usageDate: {
          gte: new Date(new Date().setUTCHours(0, 0, 0, 0)),
        },
      },
      _sum: {
        analyzedMessages: true,
        inputTokens: true,
        outputTokens: true,
        estimatedCostMicros: true,
      },
    }),
    prisma.analysisUsage.aggregate({
      where: { userId: session.user.id },
      _sum: {
        analyzedMessages: true,
        inputTokens: true,
        outputTokens: true,
        estimatedCostMicros: true,
      },
    }),
    prisma.gmailSyncRun.findFirst({
      where: { connection: { userId: session.user.id } },
      orderBy: { startedAt: "desc" },
      select: { status: true, source: true, startedAt: true },
    }),
    prisma.gmailPushNotification.findFirst({
      where: { connection: { userId: session.user.id } },
      orderBy: { receivedAt: "desc" },
      select: { status: true, receivedAt: true },
    }),
  ]);
  return (
    <RealWorkspace
      session={session}
      connection={connection}
      emails={emails}
      total={total}
      userSettings={userSettings!}
      stats={{ analyzed, pending, failed, flagged }}
      notifications={notifications}
      usage={{ daily: dailyUsage._sum, total: totalUsage._sum }}
      aiConfigured={analysisProviderConfigured()}
      monitoring={await monitoringStatusFor(session.user.id)}
      labelStatus={await labelStatusFor(session.user.id)}
      addonLink={await prisma.gmailAddonLink.findFirst({
        where: { userId: session.user.id, revokedAt: null },
        select: { email: true },
      })}
      monitoringActivity={{
        run: latestSyncRun
          ? {
              status: latestSyncRun.status,
              source: latestSyncRun.source,
              at: latestSyncRun.startedAt.toISOString(),
            }
          : null,
        push: latestPush
          ? {
              status: latestPush.status,
              at: latestPush.receivedAt.toISOString(),
            }
          : null,
      }}
      notice={(await searchParams).notice}
    />
  );
}
