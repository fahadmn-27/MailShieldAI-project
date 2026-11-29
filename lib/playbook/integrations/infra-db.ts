import "server-only";
import { Prisma } from "../../generated/prisma/client";
import { prisma } from "../../db";
import {
  rateWindows,
  type LookupCache,
  type RateDecision,
  type RateLimiter,
  type RateLimits,
} from "./infra";

/** PostgreSQL-backed lookup cache shared by all workers. */
export const dbCache: LookupCache = {
  async get(service, key) {
    const row = await prisma.externalLookupCache.findUnique({
      where: { service_keyHash: { service, keyHash: key } },
      select: { value: true, expiresAt: true },
    });
    return row && row.expiresAt > new Date() ? row.value : null;
  },
  async set(service, key, value, ttlMs) {
    const expiresAt = new Date(Date.now() + ttlMs);
    await prisma.externalLookupCache.upsert({
      where: { service_keyHash: { service, keyHash: key } },
      create: {
        service,
        keyHash: key,
        value: value as Prisma.InputJsonValue,
        expiresAt,
      },
      update: { value: value as Prisma.InputJsonValue, expiresAt },
    });
  },
};

class LimitReached extends Error {
  constructor(readonly retryAfterMs: number) {
    super("RATE_LIMITED");
  }
}

/**
 * Global rate limiter. Each window's counter is incremented with one atomic
 * conditional upsert, and all windows are reserved in one transaction, so
 * concurrent workers can never exceed a limit.
 */
export const dbRateLimiter: RateLimiter = {
  async acquire(
    service: string,
    limits: RateLimits,
    now = new Date(),
  ): Promise<RateDecision> {
    const state = await prisma.externalServiceState.findUnique({
      where: { service },
    });
    if (state && state.cooldownUntil > now)
      return {
        allowed: false,
        retryAfterMs: state.cooldownUntil.getTime() - now.getTime(),
      };
    try {
      await prisma.$transaction(async (tx) => {
        for (const item of rateWindows(limits, now)) {
          const rows = await tx.$queryRaw<{ count: number }[]>`
            INSERT INTO "ExternalRateLimit" ("service", "window", "windowStart", "count")
            VALUES (${service}, ${item.window}, ${new Date(item.start)}, 1)
            ON CONFLICT ("service", "window", "windowStart")
            DO UPDATE SET "count" = "ExternalRateLimit"."count" + 1
            WHERE "ExternalRateLimit"."count" < ${item.limit}
            RETURNING "count"`;
          if (!rows.length) throw new LimitReached(item.ends - now.getTime());
        }
      });
      return { allowed: true };
    } catch (error) {
      if (error instanceof LimitReached)
        return { allowed: false, retryAfterMs: error.retryAfterMs };
      throw error;
    }
  },
  async coolDown(service, untilMs) {
    const until = new Date(untilMs);
    await prisma.externalServiceState.upsert({
      where: { service },
      create: { service, cooldownUntil: until },
      update: { cooldownUntil: until },
    });
  },
};

/** Removes expired cache entries and rate-limit windows older than two days. */
export async function cleanupIntegrationData(now = new Date()) {
  const [cache, limits] = await Promise.all([
    prisma.externalLookupCache.deleteMany({
      where: { expiresAt: { lte: now } },
    }),
    prisma.externalRateLimit.deleteMany({
      where: { windowStart: { lt: new Date(now.getTime() - 2 * 86_400_000) } },
    }),
  ]);
  return { cache: cache.count, rateWindows: limits.count };
}
