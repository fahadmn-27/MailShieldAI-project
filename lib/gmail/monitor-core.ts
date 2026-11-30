export type MailboxChange = { emailAddress: string; historyId: string };

export function decodePush(body: unknown, expectedSubscription: string) {
  if (!body || typeof body !== "object") throw new Error("INVALID_PUSH");
  const wrapper = body as {
    subscription?: unknown;
    message?: { messageId?: unknown; data?: unknown };
  };
  if (
    wrapper.subscription !== expectedSubscription ||
    typeof wrapper.message?.messageId !== "string" ||
    !/^[A-Za-z0-9_-]{1,256}$/.test(wrapper.message.messageId) ||
    typeof wrapper.message.data !== "string" ||
    !/^[A-Za-z0-9_+\/-]{1,2048}={0,2}$/.test(wrapper.message.data)
  )
    throw new Error("INVALID_PUSH");
  let decoded: unknown;
  try {
    decoded = JSON.parse(
      Buffer.from(wrapper.message.data, "base64url").toString("utf8"),
    );
  } catch {
    throw new Error("INVALID_PUSH");
  }
  const value = decoded as Partial<MailboxChange> | null;
  if (
    !value ||
    typeof value.emailAddress !== "string" ||
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value.emailAddress) ||
    value.emailAddress.length > 254 ||
    typeof value.historyId !== "string" ||
    !/^[1-9]\d{0,19}$/.test(value.historyId)
  )
    throw new Error("INVALID_PUSH");
  const publishTime = (wrapper.message as { publishTime?: unknown })
    .publishTime;
  return {
    pubsubId: wrapper.message.messageId,
    mailbox: value.emailAddress.toLowerCase(),
    historyId: value.historyId,
    ...(typeof publishTime === "string" ? { publishTime } : {}),
  } as {
    pubsubId: string;
    mailbox: string;
    historyId: string;
    publishTime?: string;
  };
}

export function newerHistory(incoming: string, current: string | null) {
  return !current || BigInt(incoming) > BigInt(current);
}

export function notificationDisposition(
  status: string,
  attempts: number,
  incoming: string,
  current: string | null,
  hasContinuation: boolean,
) {
  if (status === "COMPLETED") return "DUPLICATE";
  if (status === "RETRY_EXHAUSTED" || (status === "FAILED" && attempts >= 5))
    return "RETRY_EXHAUSTED";
  if (!newerHistory(incoming, current) && !hasContinuation) return "OLD";
  return "SYNC";
}

export function addedMessageIds(
  history: Array<{
    messagesAdded?: Array<{ message?: { id?: string | null } | null }> | null;
  }>,
) {
  return [
    ...new Set(
      history
        .flatMap((entry) =>
          (entry.messagesAdded || []).map((item) => item.message?.id || ""),
        )
        .filter(Boolean),
    ),
  ];
}

export function hasModifyScope(scopes: string) {
  return scopes
    .split(/\s+/)
    .includes("https://www.googleapis.com/auth/gmail.modify");
}

export function desiredLabel(
  severity: "LOW" | "MEDIUM" | "HIGH",
  corrected: boolean,
) {
  return corrected || severity === "LOW" ? null : severity;
}

export function labelChanges(
  current: string[],
  mediumId: string,
  highId: string,
  desired: string | null,
) {
  const ours = [mediumId, highId];
  return {
    addLabelIds: desired && !current.includes(desired) ? [desired] : [],
    removeLabelIds: ours.filter((id) => id !== desired && current.includes(id)),
  };
}

/**
 * Google recommends calling users.watch once a day (a watch lasts 7 days).
 * Renew when there is no watch, it expires within 48 hours, or the last
 * renewal is more than 24 hours old.
 */
export function watchNeedsRenewal(
  expiresAt: Date | null,
  now = new Date(),
  renewedAt: Date | null = null,
) {
  return (
    !expiresAt ||
    expiresAt.getTime() < now.getTime() + 48 * 3600_000 ||
    (renewedAt !== null && renewedAt.getTime() < now.getTime() - 24 * 3600_000)
  );
}

export function recoveryDue(
  lastAt: Date | null,
  intervalMinutes: number,
  hasContinuation: boolean,
  now = new Date(),
) {
  return (
    hasContinuation ||
    !lastAt ||
    lastAt.getTime() < now.getTime() - intervalMinutes * 60_000
  );
}

export async function resolveMailShieldLabels(
  list: () => Promise<
    Array<{ id?: string | null; name?: string | null; type?: string | null }>
  >,
  create: (name: string) => Promise<string>,
) {
  let labels = await list();
  async function one(name: string) {
    const existing = labels.find(
      (label) => label.name === name && label.type === "user" && label.id,
    );
    if (existing?.id) return existing.id;
    try {
      return await create(name);
    } catch (error) {
      labels = await list();
      const concurrent = labels.find(
        (label) => label.name === name && label.type === "user" && label.id,
      );
      if (concurrent?.id) return concurrent.id;
      throw error;
    }
  }
  return {
    mediumLabelId: await one("MailShield - Medium Risk"),
    highLabelId: await one("MailShield - High Risk"),
  };
}

/* ---------- Phase 6.2: errors, retries, health, push validation ---------- */

export type GmailErrorCode =
  | "GMAIL_AUTH"
  | "GMAIL_PERMISSION"
  | "GMAIL_RATE_LIMIT"
  | "GMAIL_UNAVAILABLE"
  | "GMAIL_NOT_FOUND"
  | "GMAIL_HISTORY_EXPIRED"
  | null;

function retryAfterMs(value: unknown, now: number) {
  if (typeof value !== "string" && typeof value !== "number") return null;
  const seconds = Number(value);
  if (Number.isFinite(seconds) && seconds >= 0)
    return Math.min(seconds * 1000, 24 * 3600_000);
  const date = Date.parse(String(value));
  return Number.isFinite(date) ? Math.max(0, date - now) : null;
}

/**
 * Classifies a Gmail or Google OAuth error without reading its message
 * text into logs. A revoked or expired refresh token (invalid_grant, HTTP 400)
 * is an authorization failure, like HTTP 401.
 */
export function classifyGmailError(error: unknown, now = Date.now()) {
  const value = error as {
    code?: number | string;
    status?: number;
    message?: string;
    response?: {
      status?: number;
      headers?: Record<string, unknown> | { get?: (name: string) => unknown };
      data?: {
        error?:
          | string
          | { errors?: { reason?: string }[]; status?: string; code?: number };
      };
    };
    errors?: { reason?: string }[];
  } | null;
  const status =
    value?.response?.status ??
    (typeof value?.code === "number" ? value.code : undefined) ??
    value?.status;
  const data = value?.response?.data;
  const oauthError = typeof data?.error === "string" ? data.error : null;
  const reasons = [
    ...(value?.errors ?? []),
    ...(typeof data?.error === "object" ? (data.error.errors ?? []) : []),
  ]
    .map((item) => item.reason ?? "")
    .filter(Boolean);
  const headers = value?.response?.headers;
  const header =
    headers && typeof (headers as { get?: unknown }).get === "function"
      ? (headers as { get: (name: string) => unknown }).get("retry-after")
      : (headers as Record<string, unknown> | undefined)?.["retry-after"];
  let code: GmailErrorCode = null;
  if (
    status === 401 ||
    oauthError === "invalid_grant" ||
    oauthError === "unauthorized_client" ||
    /invalid_grant/.test(value?.message ?? "")
  )
    code = "GMAIL_AUTH";
  else if (
    status === 429 ||
    reasons.some((reason) =>
      ["rateLimitExceeded", "userRateLimitExceeded", "quotaExceeded"].includes(
        reason,
      ),
    )
  )
    code = "GMAIL_RATE_LIMIT";
  else if (status === 403) code = "GMAIL_PERMISSION";
  else if (status === 404) code = "GMAIL_NOT_FOUND";
  else if (typeof status === "number" && status >= 500)
    code = "GMAIL_UNAVAILABLE";
  return { code, retryAfterMs: retryAfterMs(header, now) };
}

export const MAX_FAST_RETRIES = 5;
/**
 * Exponential backoff (2, 4, 8, ... minutes, at most 60) for the first
 * failures, then every 6 hours, so monitoring never stops for good. A
 * Retry-After from Google is always respected.
 */
export function retryDelayMs(retryCount: number, retryAfter: number | null) {
  const backoff =
    retryCount >= MAX_FAST_RETRIES
      ? 6 * 3600_000
      : Math.min(60, 2 ** Math.max(1, retryCount + 1)) * 60_000;
  return Math.max(backoff, retryAfter ?? 0);
}

export type MonitoringHealth =
  | "NOT_CONNECTED"
  | "RECONNECT_REQUIRED"
  | "DISABLED"
  | "NOT_CONFIGURED"
  | "RENEWAL_DUE"
  | "BACKING_OFF"
  | "SUSPENDED"
  | "DEGRADED"
  | "ACTIVE";

/** One status, with a plain explanation, for the workspace and diagnostics. */
export function monitoringHealth(
  connection: {
    status: string;
    monitoringEnabled: boolean;
    watchExpiresAt: Date | null;
    watchRenewedAt: Date | null;
    lastNotificationAt: Date | null;
    lastAutomaticSyncAt: Date | null;
    retryCount: number;
    retryAfter: Date | null;
    monitoringError: string | null;
  } | null,
  options: {
    pubsubConfigured: boolean;
    recoveryMinutes: number;
    backlog?: number;
    now?: Date;
  },
): { status: MonitoringHealth; message: string } {
  const now = options.now ?? new Date();
  if (!connection || connection.status === "DISCONNECTED")
    return { status: "NOT_CONNECTED", message: "Gmail is not connected." };
  if (connection.status === "RECONNECT_REQUIRED")
    return {
      status: "RECONNECT_REQUIRED",
      message:
        "Gmail access expired or was revoked. Reconnect Gmail to resume monitoring.",
    };
  if (!connection.monitoringEnabled)
    return {
      status: "DISABLED",
      message: "Automatic monitoring is off. Manual sync still works.",
    };
  if (!options.pubsubConfigured)
    return {
      status: "NOT_CONFIGURED",
      message: "Pub/Sub is not configured on the server.",
    };
  if (connection.retryCount >= MAX_FAST_RETRIES)
    return {
      status: "SUSPENDED",
      message: `Monitoring failed ${connection.retryCount} times in a row (${connection.monitoringError ?? "unknown error"}). It retries every 6 hours; manual sync still works.`,
    };
  if (connection.retryAfter && connection.retryAfter > now)
    return {
      status: "BACKING_OFF",
      message: `The last attempt failed (${connection.monitoringError ?? "unknown error"}). Next retry after ${connection.retryAfter.toISOString()}.`,
    };
  if (!connection.watchExpiresAt || connection.watchExpiresAt <= now)
    return {
      status: "RENEWAL_DUE",
      message: "The Gmail watch has expired or was never created.",
    };
  if (
    watchNeedsRenewal(connection.watchExpiresAt, now, connection.watchRenewedAt)
  )
    return {
      status: "RENEWAL_DUE",
      message: "The Gmail watch is due for its daily renewal.",
    };
  const staleAfter = options.recoveryMinutes * 3 * 60_000;
  const lastActivity = Math.max(
    connection.lastNotificationAt?.getTime() ?? 0,
    connection.lastAutomaticSyncAt?.getTime() ?? 0,
  );
  if (now.getTime() - lastActivity > Math.max(staleAfter, 6 * 3600_000))
    return {
      status: "DEGRADED",
      message:
        "No notification or recovery sync recently. Check the Pub/Sub subscription and the scheduler.",
    };
  if ((options.backlog ?? 0) > 0)
    return {
      status: "DEGRADED",
      message: `${options.backlog} message(s) are waiting for Basic Analysis; it retries automatically.`,
    };
  return { status: "ACTIVE", message: "Monitoring is active." };
}

/** Pub/Sub push bodies are small; anything larger is rejected unread. */
export const PUSH_BODY_LIMIT = 16 * 1024;

/** Messages older than this are acknowledged without syncing (recovery covers them). */
export const PUSH_MAX_AGE_MS = 7 * 24 * 3600_000;

export function pushTooOld(publishTime: unknown, now = Date.now()) {
  if (typeof publishTime !== "string") return false;
  const time = Date.parse(publishTime);
  return Number.isFinite(time) && now - time > PUSH_MAX_AGE_MS;
}
