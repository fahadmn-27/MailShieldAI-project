/*
 * Cache and rate-limit interfaces for external lookups. Limits are global
 * per service because API keys are shared across all users. In-memory
 * implementations serve tests; ./infra-db.ts provides the PostgreSQL ones.
 */

export interface LookupCache {
  get(service: string, key: string): Promise<unknown | null>;
  set(
    service: string,
    key: string,
    value: unknown,
    ttlMs: number,
  ): Promise<void>;
}

export type RateLimits = { perMinute?: number; perDay?: number };
export type RateDecision =
  { allowed: true } | { allowed: false; retryAfterMs: number };

export interface RateLimiter {
  /** Reserves one request, or refuses when a window is full or the service is cooling down. */
  acquire(
    service: string,
    limits: RateLimits,
    now?: Date,
  ): Promise<RateDecision>;
  /** Pauses all calls to a service, e.g. after an HTTP 429. */
  coolDown(service: string, untilMs: number): Promise<void>;
}

function windows(limits: RateLimits, now: Date) {
  const minute = Math.floor(now.getTime() / 60_000) * 60_000;
  const day = Date.UTC(
    now.getUTCFullYear(),
    now.getUTCMonth(),
    now.getUTCDate(),
  );
  return [
    ...(limits.perMinute
      ? [
          {
            window: "minute",
            start: minute,
            limit: limits.perMinute,
            ends: minute + 60_000,
          },
        ]
      : []),
    ...(limits.perDay
      ? [
          {
            window: "day",
            start: day,
            limit: limits.perDay,
            ends: day + 86_400_000,
          },
        ]
      : []),
  ];
}
export { windows as rateWindows };

export class MemoryCache implements LookupCache {
  private entries = new Map<string, { value: unknown; expires: number }>();
  constructor(private clock: () => number = Date.now) {}
  async get(service: string, key: string) {
    const entry = this.entries.get(`${service}:${key}`);
    if (!entry || entry.expires <= this.clock()) return null;
    return entry.value;
  }
  async set(service: string, key: string, value: unknown, ttlMs: number) {
    this.entries.set(`${service}:${key}`, {
      value,
      expires: this.clock() + ttlMs,
    });
  }
}

export class MemoryRateLimiter implements RateLimiter {
  private counts = new Map<string, number>();
  private cooling = new Map<string, number>();
  async acquire(
    service: string,
    limits: RateLimits,
    now = new Date(),
  ): Promise<RateDecision> {
    const cooldown = this.cooling.get(service) ?? 0;
    if (cooldown > now.getTime())
      return { allowed: false, retryAfterMs: cooldown - now.getTime() };
    const current = windows(limits, now);
    for (const item of current)
      if (
        (this.counts.get(`${service}:${item.window}:${item.start}`) ?? 0) >=
        item.limit
      )
        return { allowed: false, retryAfterMs: item.ends - now.getTime() };
    for (const item of current) {
      const key = `${service}:${item.window}:${item.start}`;
      this.counts.set(key, (this.counts.get(key) ?? 0) + 1);
    }
    return { allowed: true };
  }
  async coolDown(service: string, untilMs: number) {
    this.cooling.set(
      service,
      Math.max(untilMs, this.cooling.get(service) ?? 0),
    );
  }
}
