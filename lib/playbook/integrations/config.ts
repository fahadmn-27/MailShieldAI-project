import type { RateLimits } from "./infra";

/*
 * Integration configuration. API keys are read from server-side environment
 * variables only; they are never sent to the browser, stored in the
 * database, logged, or included in tool results shown to the model.
 * Default limits match each service's free tier and can be lowered.
 */

type Env = Record<string, string | undefined>;

function num(value: string | undefined, fallback: number) {
  const parsed = Number(value);
  return value !== undefined &&
    value.trim() !== "" &&
    Number.isFinite(parsed) &&
    parsed >= 0
    ? parsed
    : fallback;
}
const key = (value: string | undefined) => value?.trim() || null;

export type IntegrationConfig = ReturnType<typeof integrationConfig>;

export function integrationConfig(env: Env = process.env) {
  return {
    virustotal: {
      apiKey: key(env.VIRUSTOTAL_API_KEY),
      // Public API: 4 requests/minute, 500/day, non-commercial use only.
      limits: {
        perMinute: num(env.VIRUSTOTAL_RATE_PER_MINUTE, 4),
        perDay: num(env.VIRUSTOTAL_RATE_PER_DAY, 500),
      } as RateLimits,
      baseUrl: "https://www.virustotal.com/api/v3",
    },
    urlscan: {
      apiKey: key(env.URLSCAN_API_KEY),
      limits: {
        perMinute: num(env.URLSCAN_RATE_PER_MINUTE, 5),
        perDay: num(env.URLSCAN_RATE_PER_DAY, 50),
      } as RateLimits,
      baseUrl: "https://urlscan.io/api/v1",
      /** Total time to wait for a submitted scan's result inside one stage. */
      pollBudgetMs: num(env.URLSCAN_POLL_BUDGET_MS, 45_000),
    },
    abuseipdb: {
      apiKey: key(env.ABUSEIPDB_API_KEY),
      limits: {
        perMinute: num(env.ABUSEIPDB_RATE_PER_MINUTE, 30),
        perDay: num(env.ABUSEIPDB_RATE_PER_DAY, 1000),
      } as RateLimits,
      baseUrl: "https://api.abuseipdb.com/api/v2",
      maxAgeInDays: Math.min(
        365,
        Math.max(1, num(env.ABUSEIPDB_MAX_AGE_DAYS, 90)),
      ),
    },
    ipinfo: {
      apiKey: key(env.IPINFO_TOKEN),
      limits: {
        perMinute: num(env.IPINFO_RATE_PER_MINUTE, 60),
        perDay: num(env.IPINFO_RATE_PER_DAY, 5000),
      } as RateLimits,
      baseUrl: "https://api.ipinfo.io/lite",
    },
    anyrun: {
      apiKey: key(env.ANYRUN_API_KEY),
      limits: {
        perMinute: num(env.ANYRUN_RATE_PER_MINUTE, 2),
        perDay: num(env.ANYRUN_RATE_PER_DAY, 20),
      } as RateLimits,
      baseUrl: env.ANYRUN_BASE_URL?.trim() || "https://api.any.run/v1",
      pollBudgetMs: num(env.ANYRUN_POLL_BUDGET_MS, 45_000),
    },
    emailAuth: {
      /** "system" uses the server's resolver; "doh" uses DNS-over-HTTPS. */
      resolver:
        env.EMAIL_AUTH_DNS?.trim().toLowerCase() === "doh"
          ? ("doh" as const)
          : ("system" as const),
      dohUrl:
        env.EMAIL_AUTH_DOH_URL?.trim() ||
        "https://cloudflare-dns.com/dns-query",
    },
    cacheTtlMs: {
      ip: num(env.TI_CACHE_IP_HOURS, 24) * 3_600_000,
      domain: num(env.TI_CACHE_DOMAIN_HOURS, 24) * 3_600_000,
      url: num(env.TI_CACHE_URL_HOURS, 6) * 3_600_000,
      file: num(env.TI_CACHE_FILE_HOURS, 168) * 3_600_000,
      notFound: num(env.TI_CACHE_NOT_FOUND_HOURS, 1) * 3_600_000,
    },
    thresholds: {
      /** AbuseIPDB confidence score bands. 1-24 is low-confidence and stays UNKNOWN. */
      abuseSuspicious: num(env.ABUSEIPDB_SUSPICIOUS_SCORE, 25),
      abuseMalicious: num(env.ABUSEIPDB_MALICIOUS_SCORE, 75),
      /** VirusTotal engines flagging malicious for MALICIOUS (one engine = SUSPICIOUS). */
      vtMalicious: num(env.VIRUSTOTAL_MALICIOUS_ENGINES, 2),
    },
    timeoutMs: num(env.TI_TIMEOUT_MS, 15_000),
  };
}

/** Which integrations have credentials (names only; values are never exposed). */
export function integrationStatus(env: Env = process.env) {
  const config = integrationConfig(env);
  return {
    virustotal: Boolean(config.virustotal.apiKey),
    urlscan: Boolean(config.urlscan.apiKey),
    abuseipdb: Boolean(config.abuseipdb.apiKey),
    ipinfo: Boolean(config.ipinfo.apiKey),
    anyrun: Boolean(config.anyrun.apiKey),
    emailAuthentication: true,
  };
}
