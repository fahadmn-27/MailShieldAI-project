import "server-only";
import { Prisma } from "../generated/prisma/client";
import { prisma } from "../db";
import { CONTENT_COLUMNS_OMIT } from "../email-content-core";
import { computeRiskAssessment } from "../risk/service";
import type { BasicResult } from "../basic/engine";
import { metadataGmailFor } from "./metadata-client";
import type { MetadataGmail } from "./metadata-core";
import { classifyGmailError, hasModifyScope } from "./monitor-core";
import {
  LABELS,
  LABEL_KEYS,
  LABEL_PARENT,
  LEGACY_LABEL_NAMES,
  desiredLabels,
  labelPlan,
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

/** The Deep Check result used for labels: content-analyzed assessments only. */
async function deepResult(
  userId: string,
  emailId: string,
): Promise<DeepInputForLabel> {
  const computed = await computeRiskAssessment(userId, emailId).catch(
    () => null,
  );
  const assessment = computed?.assessment;
  if (!assessment || assessment.coverage !== "CONTENT_ANALYZED") return null;
  return {
    verdict: assessment.verdict,
    confirmedMalicious: assessment.evidence.some(
      (item) => item.class === "CONFIRMED_MALICIOUS" && !item.simulated,
    ),
  };
}

export async function syncEmailLabel(userId: string, emailId: string) {
  const now = new Date();
  const token = new Date(
    now.getTime() + 2 * 60_000 + Math.floor(Math.random() * 1000),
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
    return await syncEmailLabelLocked(userId, emailId, token);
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
): Promise<LabelStatus> {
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
  const save = async (
    status: LabelStatus,
    extra: Prisma.StoredEmailUpdateManyMutationInput = {},
  ) => {
    // Fenced: only the current lock holder writes the label state.
    await prisma.storedEmail.updateMany({
      where: { id: email.id, gmailLabelLockUntil: token },
      data: { gmailLabelStatus: status, ...extra },
    });
    return status;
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
    return save("APPLIED", {
      gmailLabelKeys: plan.keys as Prisma.InputJsonValue,
      gmailLabelBasis: desired.basis,
      gmailLabelError: null,
      gmailLabelAt: at,
      gmailLabelRetries: 0,
    });
  } catch (error) {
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
    data: { gmailLabelStatus: "PENDING", gmailLabelRetries: 0 },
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
      if (classifyGmailError(error).code !== "GMAIL_NOT_FOUND") continue;
    }
    await prisma.storedEmail.update({
      where: { id: email.id },
      data: {
        gmailLabelKeys: [] as Prisma.InputJsonValue,
        gmailLabelBasis: null,
        gmailLabelStatus: "DISABLED",
      },
    });
    removed++;
  }
  return { removed };
}
