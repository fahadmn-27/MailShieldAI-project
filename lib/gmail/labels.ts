import "server-only";
import { deepCheckState } from "../deep-check-state";
import { Prisma } from "../generated/prisma/client";
import { prisma } from "../db";
import { CONTENT_COLUMNS_OMIT } from "../email-content-core";
import { computeRiskAssessment } from "../risk/service";
import type { BasicResult } from "../basic/engine";
import { metadataGmailFor } from "./metadata-client";
import { gmailIntegrationEnabled } from "./integration-mode";
import type { MetadataGmail } from "./metadata-core";
import { classifyGmailError, hasModifyScope } from "./monitor-core";
import {
  LABELS,
  LABEL_KEYS,
  LABEL_PARENT,
  LEGACY_LABEL_NAMES,
  desiredLabels,
  labelPlan,
  qualifiesForMaliciousLabel,
  LABEL_PENDING_UPDATE,
  type DeepInputForLabel,
  type LabelKey,
} from "./label-core";

/*
 * Gmail security labels (Phase 6.3).
 * - Applied automatically once the user has opted in (labelsEnabled) and
 *   granted the Gmail modify permission; no per-email approval.
 * - The decision is read from the database inside a per-email lock, so a
 *   Basic result can never overwrite a Deep Check label, whatever order the
 *   events arrive in, and every write is fenced by the lock token.
 * - Only MailShield's own labels are added or removed. No email content is
 *   read: messages are read with format=minimal (label IDs only).
 */

export type LabelStatus =
  | "APPLIED"
  | "PENDING"
  | "FAILED"
  | "DISABLED"
  | "PERMISSION_REQUIRED"
  | "RECONNECT_REQUIRED"
  | "MESSAGE_GONE"
  | "NOT_REQUIRED";

export const LABEL_MAX_RETRIES = 4;
/** Longer than the worst-case Gmail work under one lock (30 s per request). */
const LABEL_LOCK_MS = 5 * 60_000;

const httpStatus = (error: unknown) =>
  (error as { response?: { status?: number } }).response?.status;

async function createLabel(gmail: MetadataGmail, key: LabelKey | "PARENT") {
  const name = key === "PARENT" ? LABEL_PARENT : LABELS[key].name;
  const colors = key === "PARENT" ? [] : LABELS[key].colors;
  for (const color of [...colors, null]) {
    try {
      const created = await gmail.createLabel({
        name,
        labelListVisibility: "labelShow",
        messageListVisibility: "show",
        ...(color ? { color } : {}),
      });
      if (created.id) return created.id;
    } catch (error) {
      // A colour outside Gmail's palette is rejected with 400: try the next.
      if (httpStatus(error) === 400 && color) continue;
      throw error;
    }
  }
  throw new Error("LABEL_CREATE_FAILED");
}

/**
 * Resolves (and creates when missing) MailShield's labels, caching their IDs
 * on the connection. Safe under concurrency: a label created by another
 * worker in the meantime is found by re-listing.
 */
export async function ensureMailShieldLabels(
  connectionId: string,
  gmail: MetadataGmail,
  refresh = false,
) {
  const connection = await prisma.gmailConnection.findUniqueOrThrow({
    where: { id: connectionId },
    select: { mailshieldLabelIds: true },
  });
  const cached = (connection.mailshieldLabelIds ?? {}) as Partial<
    Record<LabelKey | "LEGACY", unknown>
  >;
  if (
    !refresh &&
    LABEL_KEYS.every((key) => typeof cached[key] === "string") &&
    Array.isArray(cached.LEGACY)
  )
    return {
      ids: Object.fromEntries(
        LABEL_KEYS.map((key) => [key, cached[key]]),
      ) as Record<LabelKey, string>,
      legacy: cached.LEGACY as string[],
    };
  let labels = await gmail.listLabels();
  const find = (name: string) =>
    labels.find(
      (label) => label.name === name && label.type === "user" && label.id,
    )?.id ?? null;
  const ensure = async (key: LabelKey | "PARENT") => {
    const name = key === "PARENT" ? LABEL_PARENT : LABELS[key].name;
    const existing = find(name);
    if (existing) return existing;
    try {
      return await createLabel(gmail, key);
    } catch (error) {
      labels = await gmail.listLabels();
      const concurrent = find(name);
      if (concurrent) return concurrent;
      throw error;
    }
  };
  await ensure("PARENT");
  const ids = {} as Record<LabelKey, string>;
  for (const key of LABEL_KEYS) ids[key] = await ensure(key);
  const legacy = LEGACY_LABEL_NAMES.map(find).filter(
    (id): id is string => typeof id === "string",
  );
  await prisma.gmailConnection.update({
    where: { id: connectionId },
    data: {
      mailshieldLabelIds: { ...ids, LEGACY: legacy } as Prisma.InputJsonValue,
    },
  });
  return { ids, legacy };
}

/**
 * The Deep Check result used for labels: content-analyzed assessments only,
 * and only once a Deep Check reached its validated verdict (a run in
 * progress or one that failed before its verdict keeps the Basic label).
 */
async function deepResult(
  userId: string,
  emailId: string,
): Promise<DeepInputForLabel> {
  const [runs, reports] = await Promise.all([
    prisma.playbookRun.findMany({
      where: { userId, storedEmailId: emailId },
      orderBy: { createdAt: "desc" },
      take: 5,
      select: { status: true, verdictAt: true, activeKey: true },
    }),
    prisma.analysisReport.count({ where: { userId, storedEmailId: emailId } }),
  ]);
  if (!deepCheckState(runs, reports > 0).deepChecked) return null;
  const computed = await computeRiskAssessment(userId, emailId).catch(
    () => null,
  );
  const assessment = computed?.assessment;
  if (!assessment || assessment.coverage !== "CONTENT_ANALYZED") return null;
  return {
    verdict: assessment.verdict,
    confirmedMalicious: assessment.evidence.some(qualifiesForMaliciousLabel),
  };
}

class LabelWriteBlocked extends Error {
  constructor(
    readonly reason:
      | "STALE"
      | "LOCK_LOST"
      | "DISABLED"
      | "RECONNECT_REQUIRED"
      | "PERMISSION_REQUIRED",
  ) {
    super(`LABEL_WRITE_BLOCKED_${reason}`);
  }
}

/**
 * Re-validated immediately before every Gmail label write, so an opt-out,
 * a disconnect, a revoked permission, a lost lock, or a newer assessment
 * that happened while the labels were being resolved stops the write.
 */
async function recheckBeforeWrite(
  emailId: string,
  connectionId: string,
  token: Date,
  generation: number,
) {
  const [email, connection] = await Promise.all([
    prisma.storedEmail.findUnique({
      where: { id: emailId },
      select: { gmailLabelLockUntil: true, gmailLabelGeneration: true },
    }),
    prisma.gmailConnection.findUnique({
      where: { id: connectionId },
      select: { status: true, labelsEnabled: true, grantedScopes: true },
    }),
  ]);
  if (!email || email.gmailLabelLockUntil?.getTime() !== token.getTime())
    throw new LabelWriteBlocked("LOCK_LOST");
  if (!connection || connection.status !== "CONNECTED")
    throw new LabelWriteBlocked("RECONNECT_REQUIRED");
  if (!connection.labelsEnabled) throw new LabelWriteBlocked("DISABLED");
  if (!hasModifyScope(connection.grantedScopes))
    throw new LabelWriteBlocked("PERMISSION_REQUIRED");
  if (email.gmailLabelGeneration !== generation)
    throw new LabelWriteBlocked("STALE");
}

export async function syncEmailLabel(userId: string, emailId: string) {
  // Phase 6.5: Gmail labels are not part of the active (add-on) integration.
  if (!gmailIntegrationEnabled()) return "DISABLED" as const;
  const now = new Date();
  const token = new Date(
    now.getTime() + LABEL_LOCK_MS + Math.floor(Math.random() * 1000),
  );
  const acquired = await prisma.storedEmail.updateMany({
    where: {
      id: emailId,
      userId,
      OR: [{ gmailLabelLockUntil: null }, { gmailLabelLockUntil: { lt: now } }],
    },
    data: { gmailLabelLockUntil: token },
  });
  if (!acquired.count) return "LOCKED" as const;
  try {
    // A newer assessment arriving while this sync runs bumps the generation;
    // the sync then recomputes from the newer decision (bounded), and
    // otherwise leaves the email PENDING for the next sync.
    for (let pass = 0; pass < 3; pass++) {
      const status = await syncEmailLabelLocked(userId, emailId, token);
      if (status !== "STALE") return status;
    }
    return "PENDING" as const;
  } finally {
    await prisma.storedEmail.updateMany({
      where: { id: emailId, userId, gmailLabelLockUntil: token },
      data: { gmailLabelLockUntil: null },
    });
  }
}

async function syncEmailLabelLocked(
  userId: string,
  emailId: string,
  token: Date,
): Promise<LabelStatus | "STALE"> {
  const email = await prisma.storedEmail.findFirst({
    where: { id: emailId, userId },
    omit: CONTENT_COLUMNS_OMIT,
    include: {
      gmailConnection: true,
      basicAssessments: { orderBy: { createdAt: "desc" }, take: 1 },
      reports: {
        orderBy: { version: "desc" },
        take: 1,
        include: { corrections: { where: { revertedAt: null }, take: 1 } },
      },
    },
  });
  if (!email) return "NOT_REQUIRED";
  const generation = email.gmailLabelGeneration;
  const save = async (
    status: LabelStatus,
    extra: Prisma.StoredEmailUpdateManyMutationInput = {},
  ): Promise<LabelStatus | "STALE"> => {
    // Fenced by the lock token AND the generation read above: a sync whose
    // decision was superseded by a newer assessment never records itself
    // as current; it reports STALE and the caller recomputes.
    const written = await prisma.storedEmail.updateMany({
      where: {
        id: email.id,
        gmailLabelLockUntil: token,
        gmailLabelGeneration: generation,
      },
      data: { gmailLabelStatus: status, ...extra },
    });
    return written.count ? status : "STALE";
  };
  const connection = email.gmailConnection;
  if (!connection || !email.gmailMessageId) return save("NOT_REQUIRED");
  if (connection.status !== "CONNECTED") return save("RECONNECT_REQUIRED");
  if (!connection.labelsEnabled) return save("DISABLED");
  if (!hasModifyScope(connection.grantedScopes))
    return save("PERMISSION_REQUIRED");

  const basic = email.basicAssessments[0]?.assessment as unknown as
    BasicResult | undefined;
  const deep = await deepResult(userId, email.id);
  if (!basic && !deep) return save("PENDING"); // nothing assessed yet
  const desired = desiredLabels({
    basic: basic ? { classification: basic.classification } : null,
    deep,
    userMarkedNotThreat: (email.reports[0]?.corrections.length ?? 0) > 0,
  });

  try {
    const gmail = await metadataGmailFor(connection);
    const apply = async (refresh: boolean) => {
      const { ids, legacy } = await ensureMailShieldLabels(
        connection.id,
        gmail,
        refresh,
      );
      const current = await gmail.labelIdsOf(email.gmailMessageId!);
      const plan = labelPlan(current, ids, legacy, desired);
      if (plan.addLabelIds.length || plan.removeLabelIds.length)
        await recheckBeforeWrite(email.id, connection.id, token, generation);
      await gmail.modifyMailShieldLabels(
        email.gmailMessageId!,
        { addLabelIds: plan.addLabelIds, removeLabelIds: plan.removeLabelIds },
        plan.allowed,
      );
      return plan;
    };
    let plan;
    try {
      plan = await apply(false);
    } catch (error) {
      // A MailShield label deleted or renamed by the user makes Gmail reject
      // the cached ID (400): re-resolve the labels once and retry.
      if (httpStatus(error) === 400) plan = await apply(true);
      else throw error;
    }
    const at = new Date();
    await prisma.gmailConnection.update({
      where: { id: connection.id },
      data: { lastLabelAt: at },
    });
    // What is now in Gmail is recorded even if a newer assessment arrived
    // meanwhile (so removal and the UI stay accurate); the APPLIED status
    // is recorded only if this decision is still the newest.
    await prisma.storedEmail.updateMany({
      where: { id: email.id, gmailLabelLockUntil: token },
      data: {
        gmailLabelKeys: plan.keys as Prisma.InputJsonValue,
        gmailLabelBasis: desired.basis,
        gmailLabelAt: at,
      },
    });
    return save("APPLIED", { gmailLabelError: null, gmailLabelRetries: 0 });
  } catch (error) {
    if (error instanceof LabelWriteBlocked) {
      if (error.reason === "STALE") return "STALE";
      if (error.reason === "LOCK_LOST") return "PENDING";
      return save(error.reason);
    }
    const code = classifyGmailError(error).code;
    if (code === "GMAIL_AUTH") {
      await prisma.gmailConnection.update({
        where: { id: connection.id },
        data: {
          status: "RECONNECT_REQUIRED",
          monitoringEnabled: false,
          watchExpiresAt: null,
          monitoringError: code,
        },
      });
      return save("RECONNECT_REQUIRED", { gmailLabelError: code });
    }
    if (code === "GMAIL_PERMISSION")
      return save("PERMISSION_REQUIRED", { gmailLabelError: code });
    if (code === "GMAIL_NOT_FOUND")
      return save("MESSAGE_GONE", { gmailLabelError: code });
    return save("FAILED", {
      gmailLabelError:
        code ??
        (error instanceof Error && /^[A-Z_]{3,60}$/.test(error.message)
          ? error.message
          : "LABEL_FAILED"),
      gmailLabelRetries: { increment: 1 },
    });
  }
}

/** Marks an email's labels for update after a new assessment. */
export async function markLabelPending(emailId: string) {
  await prisma.storedEmail.updateMany({
    where: {
      id: emailId,
      gmailConnectionId: { not: null },
      gmailMessageId: { not: null },
    },
    data: LABEL_PENDING_UPDATE,
  });
}

/**
 * Applies pending and retryable labels for one user (up to 20 per call, in
 * order), stopping at the deadline. Only when the user has opted in.
 */
export async function syncPendingLabels(
  userId: string,
  options: { deadline?: number } = {},
) {
  if (!gmailIntegrationEnabled()) return { applied: 0, failed: 0 };
  const connection = await prisma.gmailConnection.findUnique({
    where: { userId },
    select: { status: true, labelsEnabled: true, grantedScopes: true },
  });
  if (
    !connection ||
    connection.status !== "CONNECTED" ||
    !connection.labelsEnabled ||
    !hasModifyScope(connection.grantedScopes)
  )
    return { applied: 0, failed: 0 };
  const items = await prisma.storedEmail.findMany({
    where: {
      userId,
      expiresAt: { gt: new Date() },
      gmailMessageId: { not: null },
      gmailLabelRetries: { lt: LABEL_MAX_RETRIES },
      OR: [{ basicAssessments: { some: {} } }, { reports: { some: {} } }],
      AND: [
        {
          OR: [
            {
              gmailLabelStatus: {
                in: ["PENDING", "FAILED", "DISABLED", "PERMISSION_REQUIRED"],
              },
            },
            { gmailLabelAt: null },
          ],
        },
      ],
    },
    select: { id: true },
    take: 20,
    orderBy: { importedAt: "asc" },
  });
  let applied = 0,
    failed = 0;
  for (const item of items) {
    if (options.deadline && Date.now() > options.deadline) break;
    const status = await syncEmailLabel(userId, item.id);
    if (status === "APPLIED") applied++;
    else if (status !== "LOCKED") failed++;
  }
  return { applied, failed };
}

/** Label synchronization summary for the workspace (owner-only callers). */
export async function labelStatusFor(userId: string) {
  const [connection, counts] = await Promise.all([
    prisma.gmailConnection.findUnique({
      where: { userId },
      select: {
        labelsEnabled: true,
        grantedScopes: true,
        status: true,
        lastLabelAt: true,
      },
    }),
    prisma.storedEmail.groupBy({
      by: ["gmailLabelStatus"],
      where: {
        userId,
        gmailMessageId: { not: null },
        expiresAt: { gt: new Date() },
      },
      _count: { _all: true },
    }),
  ]);
  return {
    enabled: Boolean(connection?.labelsEnabled),
    permission: connection ? hasModifyScope(connection.grantedScopes) : false,
    connected: connection?.status === "CONNECTED",
    lastLabelAt: connection?.lastLabelAt?.toISOString() ?? null,
    counts: Object.fromEntries(
      counts.map((row) => [row.gmailLabelStatus, row._count._all]),
    ) as Record<string, number>,
  };
}

/**
 * Removes MailShield's labels (and only those) from this user's messages,
 * when the user turns labels off and asks for removal. Bounded per call.
 */
export async function removeMailShieldLabels(
  userId: string,
  options: { deadline?: number; limit?: number } = {},
) {
  if (!gmailIntegrationEnabled()) return { removed: 0 };
  const connection = await prisma.gmailConnection.findUnique({
    where: { userId },
  });
  if (
    !connection ||
    connection.status !== "CONNECTED" ||
    !hasModifyScope(connection.grantedScopes)
  )
    return { removed: 0 };
  const gmail = await metadataGmailFor(connection);
  const { ids, legacy } = await ensureMailShieldLabels(connection.id, gmail);
  const emails = await prisma.storedEmail.findMany({
    where: {
      userId,
      gmailMessageId: { not: null },
      NOT: { gmailLabelKeys: { equals: [] } },
    },
    select: { id: true, gmailMessageId: true },
    take: options.limit ?? 50,
  });
  let removed = 0;
  for (const email of emails) {
    if (options.deadline && Date.now() > options.deadline) break;
    // The user may have turned labels back on meanwhile: stop removing.
    const fresh = await prisma.gmailConnection.findUnique({
      where: { id: connection.id },
      select: { labelsEnabled: true, status: true },
    });
    if (!fresh || fresh.labelsEnabled || fresh.status !== "CONNECTED") break;
    // Same per-email lock as label syncs, so a sync in flight cannot re-add
    // a label after it was removed.
    const now = new Date();
    const token = new Date(now.getTime() + LABEL_LOCK_MS);
    const locked = await prisma.storedEmail.updateMany({
      where: {
        id: email.id,
        OR: [
          { gmailLabelLockUntil: null },
          { gmailLabelLockUntil: { lt: now } },
        ],
      },
      data: { gmailLabelLockUntil: token },
    });
    if (!locked.count) continue;
    try {
      const current = await gmail.labelIdsOf(email.gmailMessageId!);
      const plan = labelPlan(current, ids, legacy, {
        severity: null,
        deepChecked: false,
      });
      await gmail.modifyMailShieldLabels(
        email.gmailMessageId!,
        { addLabelIds: [], removeLabelIds: plan.removeLabelIds },
        plan.allowed,
      );
    } catch (error) {
      if (classifyGmailError(error).code !== "GMAIL_NOT_FOUND") {
        await prisma.storedEmail.updateMany({
          where: { id: email.id, gmailLabelLockUntil: token },
          data: { gmailLabelLockUntil: null },
        });
        continue;
      }
    }
    await prisma.storedEmail.updateMany({
      where: { id: email.id, gmailLabelLockUntil: token },
      data: {
        gmailLabelKeys: [] as Prisma.InputJsonValue,
        gmailLabelBasis: null,
        gmailLabelStatus: "DISABLED",
        gmailLabelLockUntil: null,
      },
    });
    removed++;
  }
  return { removed };
}
