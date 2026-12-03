import { createHash } from "node:crypto";
import type {
  AuthInput,
  AuthVerification,
  DomainReputation,
  ExternalResult,
  ExternalToolBackend,
  FileReputation,
  IpReputation,
  ReputationVerdict,
  SandboxInput,
  SandboxReport,
  UrlReputation,
} from "../tools/external";
import type { IntegrationConfig } from "./config";
import {
  authResolver,
  checkEmailAuthentication,
  type AuthResolver,
  type DnsResolver,
} from "./email-auth";
import type { FetchLike } from "./http";
import type { LookupCache, RateLimiter, RateLimits } from "./infra";
import {
  abuseIpdbCheck,
  abuseVerdict,
  ipinfoLite,
  submitAnyRunFile,
  urlscanSubmitAndWait,
  urlscanVerdict,
  vtDomainReport,
  vtFileReport,
  vtUrlReport,
  vtVerdict,
  type ServiceResult,
} from "./services";

/*
 * The live external tool backend. For every call it enforces, in order:
 * 1. consent (third-party lookups; URL submission; file upload),
 * 2. a configured API key (otherwise NOT_CONFIGURED),
 * 3. the cache (shared reputation data; per-user for private scans),
 * 4. the global per-service rate limit,
 * 5. the call itself, with timeout and bounded retries,
 * and maps every failure to a coverage gap. Nothing here returns "safe"
 * for missing data: absent results are gaps, unseen indicators are UNKNOWN.
 */

export type Consent = {
  /** Indicator lookups (hashes, IPs, URL hashes) at third-party services. */
  lookups: boolean;
  /** Submitting full URLs for scanning (private urlscan scans). */
  urlSubmission: boolean;
  /** Uploading attachments to the external sandbox. */
  fileUpload: boolean;
};

type Gap = ExternalResult<never>["reason"];
const gap = <T>(
  source: string,
  status: ExternalResult<T>["status"],
  reason: Gap,
): ExternalResult<T> => ({
  status,
  reason,
  source,
  simulated: false,
});

const SENSITIVE_PARAMS =
  /(^|[?&;])(token|access_token|id_token|key|apikey|api_key|sig|signature|auth|session|sessionid|sid|code|password|passwd|pwd|otp|reset|invite|unsubscribe|email|e-mail|user|uid|login|ticket|hash)=/i;

/**
 * URLs that likely identify the recipient or carry secrets are never
 * submitted for scanning, even with consent; they are only looked up by hash.
 */
export function isSensitiveUrl(url: string) {
  try {
    const parsed = new URL(url);
    if (parsed.username || parsed.password) return true;
    const rest = decodeURIComponent(
      `${parsed.pathname}${parsed.search}${parsed.hash}`,
    );
    if (
      SENSITIVE_PARAMS.test(parsed.search) ||
      SENSITIVE_PARAMS.test(parsed.hash.replace(/^#/, "?"))
    )
      return true;
    // Very long paths are opaque (and would make pattern checks slow on
    // attacker-controlled input): treat them as sensitive, never submit.
    if (rest.length > 2048) return true;
    if (
      rest
        .split(/[^A-Za-z0-9._%+@-]+/)
        .some((token) => /^[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i.test(token))
    )
      return true;
    // Long opaque path or query segments are typically per-recipient identifiers.
    return /[A-Za-z0-9_-]{32,}/.test(rest);
  } catch {
    return true;
  }
}

const severity: Record<ReputationVerdict, number> = {
  MALICIOUS: 5,
  SUSPICIOUS: 4,
  UNKNOWN: 3,
  LOW_RISK: 2,
  NO_REPORTED_ABUSE: 1,
  CLEAN: 0,
};
/** Worst verdict wins; CLEAN only when every source says CLEAN. */
export function combineVerdicts(
  verdicts: ReputationVerdict[],
): ReputationVerdict {
  if (!verdicts.length) return "UNKNOWN";
  return verdicts.reduce(
    (worst, item) => (severity[item] > severity[worst] ? item : worst),
    "CLEAN" as ReputationVerdict,
  );
}

export function createLiveBackend(options: {
  config: IntegrationConfig;
  cache: LookupCache;
  limiter: RateLimiter;
  consent: Consent;
  /** Scopes cached private-scan results to their owner. */
  userId: string;
  fetchImpl?: FetchLike;
  resolver?: DnsResolver;
  sleep?: (ms: number) => Promise<void>;
}): ExternalToolBackend {
  const { config, cache, limiter, consent } = options;
  const context = (service: { apiKey: string | null; baseUrl: string }) => ({
    apiKey: service.apiKey!,
    baseUrl: service.baseUrl,
    timeoutMs: config.timeoutMs,
    fetchImpl: options.fetchImpl,
    sleep: options.sleep,
  });
  const hashKey = (value: string) =>
    createHash("sha256").update(value).digest("hex");

  /** Runs one service call through consent, key, cache, and rate-limit checks. */
  async function guarded<T>(
    service: string,
    settings: { apiKey: string | null; limits: RateLimits },
    cacheKey: string,
    ttlMs: number,
    needs: keyof Consent,
    call: () => Promise<ServiceResult<T>>,
  ): Promise<ServiceResult<T> & { cached?: boolean; gapReason?: Gap }> {
    if (!consent[needs])
      return { status: "ERROR", gapReason: "CONSENT_REQUIRED" };
    if (!settings.apiKey)
      return { status: "ERROR", gapReason: "NOT_CONFIGURED" };
    const hit = (await cache.get(service, cacheKey)) as ServiceResult<T> | null;
    if (hit) return { ...hit, cached: true };
    const decision = await limiter.acquire(service, settings.limits);
    if (!decision.allowed)
      return {
        status: "RATE_LIMITED",
        retryAfterMs: decision.retryAfterMs,
        gapReason: "RATE_LIMITED",
      };
    const result = await call();
    if (result.status === "RATE_LIMITED") {
      await limiter.coolDown(
        service,
        Date.now() + Math.max(60_000, result.retryAfterMs ?? 60_000),
      );
      return { ...result, gapReason: "RATE_LIMITED" };
    }
    if (result.status === "UNAUTHORIZED")
      return { ...result, gapReason: "NOT_CONFIGURED" };
    if (result.status === "ERROR")
      return { ...result, gapReason: "SERVICE_UNAVAILABLE" };
    if (result.status === "OK")
      await cache.set(service, cacheKey, result, ttlMs);
    if (result.status === "NOT_FOUND")
      await cache.set(service, cacheKey, result, config.cacheTtlMs.notFound);
    return result;
  }

  function failure<T>(
    source: string,
    result: { status: string; gapReason?: Gap },
  ): ExternalResult<T> {
    return gap<T>(
      source,
      result.status === "RATE_LIMITED"
        ? "RATE_LIMITED"
        : result.gapReason === "SERVICE_UNAVAILABLE"
          ? "ERROR"
          : "UNAVAILABLE",
      result.gapReason ?? "TOOL_ERROR",
    );
  }

  // A fresh resolver per check, so the check's deadline cancels only its own queries.
  const resolverFor = (): AuthResolver =>
    options.resolver
      ? { resolve: options.resolver }
      : authResolver(config.emailAuth, options.fetchImpl);

  return {
    mode: "live",

    async verifyAuthentication(
      input: AuthInput,
    ): Promise<ExternalResult<AuthVerification>> {
      if (!input.raw) return gap("dns", "UNAVAILABLE", "INPUT_UNAVAILABLE");
      try {
        const check = await checkEmailAuthentication(input.raw, resolverFor());
        if (check.status === "UNAVAILABLE")
          return gap("dns", "ERROR", "SERVICE_UNAVAILABLE");
        // PARTIAL results carry UNKNOWN methods, which count as unknown
        // evidence (never as a completed check) and block a BENIGN verdict.
        return {
          status: "OK",
          source: "dns",
          simulated: false,
          data: check.data,
        };
      } catch {
        return gap("dns", "ERROR", "SERVICE_UNAVAILABLE");
      }
    },

    async lookupDomain(
      domain: string,
    ): Promise<ExternalResult<DomainReputation>> {
      const result = await guarded(
        "virustotal",
        config.virustotal,
        hashKey(`domain:${domain.toLowerCase()}`),
        config.cacheTtlMs.domain,
        "lookups",
        () => vtDomainReport(domain, context(config.virustotal)),
      );
      if (result.status === "NOT_FOUND")
        return {
          status: "OK",
          source: "virustotal",
          simulated: false,
          data: { verdict: "UNKNOWN", detections: null },
        };
      if (result.status !== "OK" || !result.data)
        return failure("virustotal", result);
      return {
        status: "OK",
        source: "virustotal",
        simulated: false,
        data: {
          verdict: vtVerdict(result.data, config.thresholds.vtMalicious),
          detections: result.data.malicious,
        },
      };
    },

    async lookupIp(ip: string): Promise<ExternalResult<IpReputation>> {
      const abuse = await guarded(
        "abuseipdb",
        config.abuseipdb,
        hashKey(ip),
        config.cacheTtlMs.ip,
        "lookups",
        () =>
          abuseIpdbCheck(ip, {
            ...context(config.abuseipdb),
            maxAgeInDays: config.abuseipdb.maxAgeInDays,
          }),
      );
      const geo = await guarded(
        "ipinfo",
        config.ipinfo,
        hashKey(ip),
        config.cacheTtlMs.ip,
        "lookups",
        () => ipinfoLite(ip, context(config.ipinfo)),
      );
      const sources = {
        abuseipdb: abuse.gapReason ?? abuse.status,
        ipinfo: geo.gapReason ?? geo.status,
      };
      // Reputation comes from AbuseIPDB; geolocation alone is not a reputation.
      if (abuse.status !== "OK" || !abuse.data)
        return { ...failure("abuseipdb", abuse), data: undefined };
      return {
        status: "OK",
        source: geo.status === "OK" ? "abuseipdb+ipinfo" : "abuseipdb",
        simulated: false,
        data: {
          verdict: abuseVerdict(abuse.data, config.thresholds),
          abuseScore: abuse.data.abuseConfidenceScore,
          totalReports: abuse.data.totalReports,
          isWhitelisted: abuse.data.isWhitelisted,
          country: geo.data?.countryCode ?? abuse.data.countryCode,
          asn: geo.data?.asn
            ? `${geo.data.asn}${geo.data.asName ? ` ${geo.data.asName}` : ""}`
            : null,
          sources,
        },
      };
    },

    async checkUrl(
      url: string,
      opts = {},
    ): Promise<ExternalResult<UrlReputation>> {
      const vt = await guarded(
        "virustotal",
        config.virustotal,
        hashKey(`url:${url}`),
        config.cacheTtlMs.url,
        "lookups",
        () => vtUrlReport(url, context(config.virustotal)),
      );
      const verdicts: ReputationVerdict[] = [];
      const sources: Record<string, string> = {
        virustotal: vt.gapReason ?? vt.status,
      };
      let detections: number | null = null;
      if (vt.status === "OK" && vt.data) {
        verdicts.push(vtVerdict(vt.data, config.thresholds.vtMalicious));
        detections = vt.data.malicious;
      }
      if (vt.status === "NOT_FOUND") verdicts.push("UNKNOWN");

      let finalUrl: string | null = null;
      let submitted = false;
      if (opts.allowSubmission) {
        if (isSensitiveUrl(url)) sources.urlscan = "SKIPPED_SENSITIVE_URL";
        else {
          // Private scans are cached per user so one user's scan never answers another's.
          const scan = await guarded(
            "urlscan",
            config.urlscan,
            hashKey(`${options.userId}:${url}`),
            config.cacheTtlMs.url,
            "urlSubmission",
            () =>
              urlscanSubmitAndWait(url, {
                ...context(config.urlscan),
                pollBudgetMs: config.urlscan.pollBudgetMs,
              }),
          );
          sources.urlscan = scan.gapReason ?? scan.status;
          submitted = scan.status === "OK" || scan.status === "PENDING";
          if (scan.status === "OK" && scan.data) {
            verdicts.push(urlscanVerdict(scan.data));
            finalUrl = scan.data.finalUrl;
          }
        }
      } else sources.urlscan = "NOT_REQUESTED";

      if (!verdicts.length)
        return { ...failure("virustotal", vt), data: undefined };
      return {
        status: "OK",
        source:
          Object.entries(sources)
            .filter(([, value]) => value === "OK" || value === "NOT_FOUND")
            .map(([name]) => name)
            .join("+") || "virustotal",
        simulated: false,
        data: {
          verdict: combineVerdicts(verdicts),
          detections,
          finalUrl,
          sources,
          submitted,
        },
      };
    },

    async lookupHash(sha256: string): Promise<ExternalResult<FileReputation>> {
      const vt = await guarded(
        "virustotal",
        config.virustotal,
        `file:${sha256.toLowerCase()}`,
        config.cacheTtlMs.file,
        "lookups",
        () => vtFileReport(sha256, context(config.virustotal)),
      );
      if (vt.status === "NOT_FOUND")
        return {
          status: "OK",
          source: "virustotal",
          simulated: false,
          data: { verdict: "UNKNOWN", detections: null, label: null },
        };
      if (vt.status !== "OK" || !vt.data) return failure("virustotal", vt);
      const data = vt.data as typeof vt.data & { label?: string | null };
      return {
        status: "OK",
        source: "virustotal",
        simulated: false,
        data: {
          verdict: vtVerdict(data, config.thresholds.vtMalicious),
          detections: data.malicious,
          label: data.label ?? null,
        },
      };
    },

    async submitSandbox(
      input: SandboxInput,
      opts = {},
    ): Promise<ExternalResult<SandboxReport>> {
      // Uploading a file needs both the run's explicit consent and this specific request.
      if (!consent.fileUpload || !opts.allowUpload)
        return gap("anyrun", "UNAVAILABLE", "CONSENT_REQUIRED");
      if (!config.anyrun.apiKey)
        return gap("anyrun", "UNAVAILABLE", "NOT_CONFIGURED");
      const result = await guarded(
        "anyrun",
        config.anyrun,
        hashKey(`${options.userId}:${input.sha256}`),
        config.cacheTtlMs.file,
        "fileUpload",
        async () => {
          const bytes = await input.loadBytes();
          if (!bytes)
            return {
              status: "ERROR",
              error: "INPUT_UNAVAILABLE",
            } as ServiceResult<never>;
          return submitAnyRunFile(
            { bytes, fileName: input.fileName },
            {
              ...context(config.anyrun),
              pollBudgetMs: config.anyrun.pollBudgetMs,
            },
          );
        },
      );
      if (result.status === "PENDING")
        return {
          status: "OK",
          source: "anyrun",
          simulated: false,
          data: {
            verdict: "UNKNOWN",
            behaviors: [],
            pending: true,
            taskId: result.data?.taskId ?? null,
          },
        };
      if (result.status !== "OK" || !result.data)
        return failure("anyrun", result);
      return {
        status: "OK",
        source: "anyrun",
        simulated: false,
        data: {
          verdict: result.data.verdict,
          behaviors: result.data.tags,
          taskId: result.data.taskId,
        },
      };
    },
  };
}
