import "server-only";
import { LABEL_PENDING_UPDATE } from "../gmail/label-core";
import { createHash } from "node:crypto";
import { Prisma } from "../generated/prisma/client";
import { prisma } from "../db";
import { addressDomain } from "../playbook/header-core";
import { integrationConfig } from "../playbook/integrations/config";
import { dbCache, dbRateLimiter } from "../playbook/integrations/infra-db";
import { createLiveBackend } from "../playbook/integrations/live-backend";
import {
  authResolver,
  verifySpfOnly,
} from "../playbook/integrations/email-auth";
import type { CapturedHeaders } from "../headers-core";
import { smtpContext } from "../playbook/header-core";
import {
  analyzeMetadata,
  connectingIp,
  senderDomains,
  type BasicInput,
} from "./engine";

/*
 * Basic Analysis service: automatic and metadata-only.
 * It selects only metadata columns from the database, sends only an IP
 * address or a domain name to outside services (and only with the user's
 * lookup consent), and never calls an AI provider.
 */

export type BasicLookupBackend = {
  lookupIp(ip: string): Promise<{
    status: string;
    reason?: string;
    source: string;
    data?: { verdict: string };
  }>;
  lookupDomain(domain: string): Promise<{
    status: string;
    reason?: string;
    source: string;
    data?: { verdict: string };
  }>;
  verifySpf(input: {
    clientIp: string;
    mailFrom: string;
    helo: string | null;
  }): Promise<string>;
};

export function liveBasicBackend(
  userId: string,
  lookupsAllowed: boolean,
): BasicLookupBackend {
  const config = integrationConfig();
  const live = createLiveBackend({
    config,
    cache: dbCache,
    limiter: dbRateLimiter,
    userId,
    // Basic Analysis never submits URLs or uploads files.
    consent: {
      lookups: lookupsAllowed,
      urlSubmission: false,
      fileUpload: false,
    },
  });
  return {
    lookupIp: (ip) => live.lookupIp(ip),
    lookupDomain: (domain) => live.lookupDomain!(domain),
    verifySpf: (input) => verifySpfOnly(input, authResolver(config.emailAuth)),
  };
}

/**
 * Gmail Add-on emails never get Basic Analysis (automatic, batch or single):
 * they are analyzed only in an explicitly authorized Deep Check.
 */
const NOT_ADDON = { source: { not: "GMAIL_ADDON" } } as const;

/** Columns Basic Analysis may read. Body, links, and content are not selected. */
export const BASIC_EMAIL_SELECT = {
  id: true,
  userId: true,
  source: true,
  sender: true,
  replyTo: true,
  subject: true,
  selectedHeaders: true,
  rawHeaders: true,
} satisfies Prisma.StoredEmailSelect;

const lookupStatus = (result: { status: string; reason?: string }) =>
  result.status === "OK"
    ? "OK"
    : result.reason === "CONSENT_REQUIRED" ||
        result.reason === "NOT_CONFIGURED" ||
        result.reason === "RATE_LIMITED"
      ? "NOT_PERFORMED"
      : "UNKNOWN";

export async function runBasicAnalysis(
  userId: string,
  emailId: string,
  backend?: BasicLookupBackend,
) {
  const [email, user] = await Promise.all([
    prisma.storedEmail.findFirst({
      where: {
        id: emailId,
        userId,
        expiresAt: { gt: new Date() },
        ...NOT_ADDON,
      },
      select: BASIC_EMAIL_SELECT,
    }),
    prisma.user.findUnique({
      where: { id: userId },
      select: { threatIntelLookupsEnabled: true },
    }),
  ]);
  if (!email || !user) throw new Error("EMAIL_NOT_FOUND");
  const lookupsAllowed = user.threatIntelLookupsEnabled;
  const lookupsBackend = backend ?? liveBasicBackend(userId, lookupsAllowed);
  const rawHeaders = (email.rawHeaders as CapturedHeaders | null) ?? null;
  const headers = (email.selectedHeaders || {}) as Record<
    string,
    string | null
  >;
  const ip = connectingIp(rawHeaders);
  const domains = senderDomains(email);
  const results: BasicInput["lookups"]["results"] = [];
  const notConsented = (
    kind: BasicInput["lookups"]["results"][number]["kind"],
    target: string | null,
  ) =>
    results.push({
      kind,
      target,
      status: "NOT_PERFORMED",
      reason: "CONSENT_REQUIRED",
    });

  if (!lookupsAllowed) {
    if (ip) notConsented("SENDER_IP", ip);
    if (domains.sender) notConsented("SENDER_DOMAIN", domains.sender);
    if (domains.replyTo && domains.replyTo !== domains.sender)
      notConsented("REPLY_TO_DOMAIN", domains.replyTo);
    if (ip) notConsented("SPF", null);
  } else {
    // Independent lookups run in parallel; each sends one IP or domain only.
    const mailFrom = headers.returnPath?.match(/<?([^<>\s]+@[^<>\s]+)>?/)?.[1];
    const smtp = smtpContext(rawHeaders);
    const helo = smtp.trusted ? smtp.helo : null;
    const jobs: Promise<void>[] = [];
    if (ip)
      jobs.push(
        lookupsBackend.lookupIp(ip).then((result) => {
          results.push({
            kind: "SENDER_IP",
            target: ip,
            status: lookupStatus(result),
            reason: result.reason,
            verdict: result.data?.verdict,
            source: result.source,
          });
        }),
      );
    for (const [kind, domain] of [
      ["SENDER_DOMAIN", domains.sender],
      [
        "REPLY_TO_DOMAIN",
        domains.replyTo !== domains.sender ? domains.replyTo : null,
      ],
    ] as const)
      if (domain)
        jobs.push(
          lookupsBackend.lookupDomain(domain).then((result) => {
            results.push({
              kind,
              target: domain,
              status:
                result.data?.verdict === "UNKNOWN"
                  ? "UNKNOWN"
                  : lookupStatus(result),
              reason: result.reason,
              verdict: result.data?.verdict,
              source: result.source,
            });
          }),
        );
    // Basic Analysis has no original message, so no verified SMTP context.
    // SPF runs only for the dormant connected-mailbox source; for an uploaded
    // file it is UNKNOWN and no DNS query is made.
    if (ip && mailFrom && email.source !== "GMAIL")
      results.push({
        kind: "SPF",
        target: addressDomain(mailFrom),
        status: "UNKNOWN",
        reason: "UNTRUSTED_SMTP_CONTEXT",
      });
    else if (ip && mailFrom)
      jobs.push(
        lookupsBackend
          .verifySpf({ clientIp: ip, mailFrom, helo })
          .then((verdict) => {
            results.push({
              kind: "SPF",
              target: addressDomain(mailFrom),
              status: verdict === "UNKNOWN" ? "UNKNOWN" : "OK",
              verdict,
              source: "dns",
            });
          })
          .catch(() => {
            results.push({
              kind: "SPF",
              target: addressDomain(mailFrom),
              status: "UNKNOWN",
              reason: "SERVICE_UNAVAILABLE",
            });
          }),
      );
    await Promise.all(
      jobs.map((job) =>
        job.catch(() => {
          /* a failed lookup is simply missing; never treated as safe */
        }),
      ),
    );
  }
  const order = ["SENDER_IP", "SENDER_DOMAIN", "REPLY_TO_DOMAIN", "SPF"];
  results.sort((a, b) => order.indexOf(a.kind) - order.indexOf(b.kind));

  const result = analyzeMetadata({
    sender: email.sender,
    replyTo: email.replyTo,
    subject: email.subject,
    selectedHeaders: headers,
    rawHeaders,
    lookups: { senderIp: ip, results },
  });
  const inputsHash = createHash("sha256")
    .update(JSON.stringify({ version: result.version, result }))
    .digest("hex");
  const existing = await prisma.basicAssessment.findUnique({
    where: {
      storedEmailId_inputsHash: { storedEmailId: email.id, inputsHash },
    },
    select: { id: true },
  });
  if (existing) return { id: existing.id, result, created: false };
  const row = await prisma.basicAssessment.create({
    data: {
      storedEmailId: email.id,
      userId,
      version: result.version,
      inputsHash,
      score: result.score,
      level: result.level,
      classification: result.classification,
      assessment: result as unknown as Prisma.InputJsonValue,
    },
  });
  // A new assessment for a Gmail message: its MailShield label is updated by
  // the next label sync (only if the user opted in to labels).
  await prisma.storedEmail.updateMany({
    where: {
      id: email.id,
      gmailConnectionId: { not: null },
      gmailMessageId: { not: null },
    },
    data: LABEL_PENDING_UPDATE,
  });
  return { id: row.id, result, created: true };
}

export const BASIC_MAX_ATTEMPTS = 6;
/** How long one worker holds an email while analyzing it. */
const BASIC_LEASE_MS = 3 * 60_000;

/**
 * Basic Analysis for the given emails, or for this user's backlog: emails
 * without an assessment whose retry time has come.
 * - Each email is leased before analysis, so concurrent workers (a push and
 *   the scheduler) never analyze the same email twice; a lease left by a
 *   worker that was stopped expires and the email is picked up again.
 * - Failures back off (5, 10, 20, ... minutes) and stop after
 *   BASIC_MAX_ATTEMPTS; they stay visible as backlog.
 * - Gmail emails of a mailbox that is no longer connected are skipped.
 * - No new email is started after `deadline`.
 */
export async function runBasicBatch(
  userId: string,
  emailIds?: string[],
  backend?: BasicLookupBackend,
  options: { deadline?: number } = {},
) {
  const now = new Date();
  const ids =
    emailIds ??
    (
      await prisma.storedEmail.findMany({
        where: {
          userId,
          ...NOT_ADDON,
          expiresAt: { gt: now },
          basicAssessments: { none: {} },
          automaticAnalysisRetries: { lt: BASIC_MAX_ATTEMPTS },
          OR: [
            { automaticAnalysisNextAt: null },
            { automaticAnalysisNextAt: { lte: now } },
          ],
        },
        select: { id: true },
        orderBy: { importedAt: "asc" },
        take: 50,
      })
    ).map((item) => item.id);
  let completed = 0,
    failed = 0,
    skipped = 0;
  for (const id of ids) {
    if (options.deadline && Date.now() > options.deadline) {
      skipped++;
      continue;
    }
    const leaseNow = new Date();
    const lease = await prisma.storedEmail.updateMany({
      where: {
        id,
        userId,
        ...NOT_ADDON,
        basicAssessments: { none: {} },
        automaticAnalysisRetries: { lt: BASIC_MAX_ATTEMPTS },
        OR: [
          { automaticAnalysisNextAt: null },
          { automaticAnalysisNextAt: { lte: leaseNow } },
        ],
        AND: [
          {
            OR: [
              { source: { not: "GMAIL" } },
              { gmailConnection: { status: "CONNECTED" } },
            ],
          },
        ],
      },
      data: {
        automaticAnalysisNextAt: new Date(leaseNow.getTime() + BASIC_LEASE_MS),
      },
    });
    if (!lease.count) {
      skipped++;
      continue;
    }
    try {
      await runBasicAnalysis(userId, id, backend);
      await prisma.storedEmail.updateMany({
        where: { id, userId },
        data: { automaticAnalysisRetries: 0, automaticAnalysisNextAt: null },
      });
      completed++;
    } catch {
      failed++;
      const row = await prisma.storedEmail.findFirst({
        where: { id, userId },
        select: { automaticAnalysisRetries: true },
      });
      const attempts = (row?.automaticAnalysisRetries ?? 0) + 1;
      await prisma.storedEmail.updateMany({
        where: { id, userId },
        data: {
          automaticAnalysisRetries: attempts,
          automaticAnalysisNextAt: new Date(
            Date.now() + Math.min(24 * 60, 5 * 2 ** (attempts - 1)) * 60_000,
          ),
        },
      });
    }
  }
  return { completed, failed, skipped };
}

/** Emails still waiting for Basic Analysis (for monitoring status). */
export function basicBacklog(userId: string) {
  return prisma.storedEmail.count({
    where: {
      userId,
      ...NOT_ADDON,
      expiresAt: { gt: new Date() },
      basicAssessments: { none: {} },
    },
  });
}
