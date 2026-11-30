import { createHash } from "node:crypto";
import type { ReputationVerdict } from "../tools/external";
import { IntegrationError, requestJson, type FetchLike } from "./http";

/*
 * Clients for the external security services. Each returns a ServiceResult;
 * consent, caching, rate limiting, and mapping to gaps happen in
 * ./live-backend.ts. Only indicators (hashes, IPs, URLs) are sent, never
 * email content, and file uploads happen only in submitAnyRunFile.
 */

export type ServiceStatus =
  "OK" | "NOT_FOUND" | "PENDING" | "RATE_LIMITED" | "UNAUTHORIZED" | "ERROR";
export type ServiceResult<T> = {
  status: ServiceStatus;
  data?: T;
  retryAfterMs?: number | null;
  error?: string;
};
export type ServiceContext = {
  apiKey: string;
  baseUrl: string;
  timeoutMs: number;
  fetchImpl?: FetchLike;
  sleep?: (ms: number) => Promise<void>;
};

function classify<T>(
  status: number,
  retryAfterMs: number | null,
): ServiceResult<T> | null {
  if (status === 429) return { status: "RATE_LIMITED", retryAfterMs };
  if (status === 401 || status === 403) return { status: "UNAUTHORIZED" };
  if (status === 404) return { status: "NOT_FOUND" };
  if (status < 200 || status >= 300)
    return { status: "ERROR", error: `HTTP_${status}` };
  return null;
}

async function safe<T>(
  work: () => Promise<ServiceResult<T>>,
): Promise<ServiceResult<T>> {
  try {
    return await work();
  } catch (error) {
    return {
      status: "ERROR",
      error:
        error instanceof IntegrationError
          ? error.message
          : "INTEGRATION_FAILED",
    };
  }
}

/* ---------- VirusTotal (API v3) ---------- */
export type VtStats = {
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
};

export function vtVerdict(
  stats: Partial<VtStats> | undefined,
  maliciousEngines: number,
): ReputationVerdict {
  if (!stats) return "UNKNOWN";
  const malicious = stats.malicious ?? 0;
  const suspicious = stats.suspicious ?? 0;
  if (malicious >= maliciousEngines) return "MALICIOUS";
  if (malicious > 0 || suspicious > 0) return "SUSPICIOUS";
  return (stats.harmless ?? 0) + (stats.undetected ?? 0) > 0
    ? "CLEAN"
    : "UNKNOWN";
}

/** URL identifier: SHA-256 of the URL, so the URL itself is not sent for a lookup. */
export function vtUrlId(url: string) {
  let canonical = url;
  try {
    canonical = new URL(url).href;
  } catch {
    /* keep as given */
  }
  return createHash("sha256").update(canonical).digest("hex");
}

async function vtObject(path: string, context: ServiceContext) {
  return safe(async () => {
    const response = await requestJson({
      service: "virustotal",
      url: `${context.baseUrl}${path}`,
      headers: { "x-apikey": context.apiKey },
      timeoutMs: context.timeoutMs,
      fetchImpl: context.fetchImpl,
      sleep: context.sleep,
    });
    const failure = classify<VtStats>(response.status, response.retryAfterMs);
    if (failure) return failure;
    const attributes =
      (response.json as { data?: { attributes?: Record<string, unknown> } })
        ?.data?.attributes ?? {};
    const stats = attributes.last_analysis_stats as
      Partial<VtStats> | undefined;
    if (!stats)
      return {
        status: "ERROR",
        error: "INTEGRATION_BAD_RESPONSE",
      } as ServiceResult<VtStats>;
    return {
      status: "OK",
      data: {
        malicious: stats.malicious ?? 0,
        suspicious: stats.suspicious ?? 0,
        harmless: stats.harmless ?? 0,
        undetected: stats.undetected ?? 0,
        label:
          (
            attributes.popular_threat_classification as
              { suggested_threat_label?: string } | undefined
          )?.suggested_threat_label ?? null,
      },
    } as ServiceResult<VtStats & { label: string | null }>;
  });
}

export const vtUrlReport = (url: string, context: ServiceContext) =>
  vtObject(`/urls/${vtUrlId(url)}`, context);
/** Domain report: only the domain name is sent, never an address or URL. */
export const vtDomainReport = (domain: string, context: ServiceContext) =>
  vtObject(`/domains/${encodeURIComponent(domain.toLowerCase())}`, context);
export const vtFileReport = (sha256: string, context: ServiceContext) =>
  vtObject(`/files/${sha256.toLowerCase()}`, context);

/* ---------- urlscan.io ---------- */
export type UrlscanResult = {
  malicious: boolean;
  score: number | null;
  finalUrl: string | null;
  uuid: string;
};

/** Submits a PRIVATE scan and waits for the result within a time budget. Requires explicit consent upstream. */
export async function urlscanSubmitAndWait(
  url: string,
  context: ServiceContext & { pollBudgetMs: number },
): Promise<ServiceResult<UrlscanResult>> {
  return safe(async () => {
    const submit = await requestJson({
      service: "urlscan",
      url: `${context.baseUrl}/scan/`,
      method: "POST",
      headers: {
        "API-Key": context.apiKey,
        "content-type": "application/json",
      },
      body: JSON.stringify({ url, visibility: "private" }),
      timeoutMs: context.timeoutMs,
      retries: 0,
      fetchImpl: context.fetchImpl,
    });
    const failure = classify<UrlscanResult>(submit.status, submit.retryAfterMs);
    if (failure)
      return failure.status === "NOT_FOUND"
        ? { status: "ERROR", error: "HTTP_404" }
        : failure;
    const uuid = (submit.json as { uuid?: string })?.uuid;
    if (!uuid || !/^[0-9a-f-]{36}$/i.test(uuid))
      return { status: "ERROR", error: "INTEGRATION_BAD_RESPONSE" };
    const sleep =
      context.sleep ??
      ((ms: number) => new Promise((resolve) => setTimeout(resolve, ms)));
    // The result endpoint returns 404 until the scan has finished.
    let waited = 0;
    for (const delay of [
      10_000, 5_000, 5_000, 5_000, 5_000, 5_000, 5_000, 5_000,
    ]) {
      if (waited + delay > context.pollBudgetMs) break;
      await sleep(delay);
      waited += delay;
      const result = await requestJson({
        service: "urlscan",
        url: `${context.baseUrl}/result/${uuid}/`,
        headers: { "API-Key": context.apiKey },
        timeoutMs: context.timeoutMs,
        fetchImpl: context.fetchImpl,
        sleep: context.sleep,
      });
      if (result.status === 404) continue;
      if (result.status === 410)
        return { status: "ERROR", error: "RESULT_DELETED" };
      const failed = classify<UrlscanResult>(
        result.status,
        result.retryAfterMs,
      );
      if (failed) return failed;
      const body = result.json as {
        verdicts?: { overall?: { malicious?: boolean; score?: number } };
        page?: { url?: string };
      };
      return {
        status: "OK",
        data: {
          uuid,
          malicious: Boolean(body?.verdicts?.overall?.malicious),
          score:
            typeof body?.verdicts?.overall?.score === "number"
              ? body.verdicts.overall.score
              : null,
          finalUrl: body?.page?.url ?? null,
        },
      };
    }
    return {
      status: "PENDING",
      data: { uuid, malicious: false, score: null, finalUrl: null },
    };
  });
}

export function urlscanVerdict(result: UrlscanResult): ReputationVerdict {
  if (result.malicious) return "MALICIOUS";
  if ((result.score ?? 0) > 0) return "SUSPICIOUS";
  return "CLEAN";
}

/* ---------- AbuseIPDB (API v2) ---------- */
export type AbuseResult = {
  abuseConfidenceScore: number;
  totalReports: number;
  countryCode: string | null;
  isTor: boolean;
  isWhitelisted: boolean | null;
  usageType: string | null;
};

export async function abuseIpdbCheck(
  ip: string,
  context: ServiceContext & { maxAgeInDays: number },
): Promise<ServiceResult<AbuseResult>> {
  return safe(async () => {
    const response = await requestJson({
      service: "abuseipdb",
      url: `${context.baseUrl}/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=${context.maxAgeInDays}`,
      headers: { Key: context.apiKey },
      timeoutMs: context.timeoutMs,
      fetchImpl: context.fetchImpl,
      sleep: context.sleep,
    });
    const failure = classify<AbuseResult>(
      response.status,
      response.retryAfterMs,
    );
    if (failure) return failure;
    const data = (response.json as { data?: Record<string, unknown> })?.data;
    if (!data || typeof data.abuseConfidenceScore !== "number")
      return { status: "ERROR", error: "INTEGRATION_BAD_RESPONSE" };
    return {
      status: "OK",
      data: {
        abuseConfidenceScore: data.abuseConfidenceScore,
        totalReports:
          typeof data.totalReports === "number" ? data.totalReports : 0,
        countryCode: (data.countryCode as string) ?? null,
        isTor: Boolean(data.isTor),
        isWhitelisted:
          typeof data.isWhitelisted === "boolean" ? data.isWhitelisted : null,
        usageType: (data.usageType as string) ?? null,
      },
    };
  });
}

/**
 * Score 0 with no reports = NO_REPORTED_ABUSE: nobody reported this IP in
 * the window. That is not proof it is safe, so it is never CLEAN.
 * Scores 1-24 stay UNKNOWN; Tor exit nodes are at least SUSPICIOUS.
 */
export function abuseVerdict(
  result: AbuseResult,
  thresholds: { abuseSuspicious: number; abuseMalicious: number },
): ReputationVerdict {
  if (result.abuseConfidenceScore >= thresholds.abuseMalicious)
    return "MALICIOUS";
  if (result.abuseConfidenceScore >= thresholds.abuseSuspicious || result.isTor)
    return "SUSPICIOUS";
  if (result.abuseConfidenceScore === 0 && result.totalReports === 0)
    return "NO_REPORTED_ABUSE";
  // Whitelisted with score 0 despite reports: low risk, not safe.
  if (result.abuseConfidenceScore === 0 && result.isWhitelisted === true)
    return "LOW_RISK";
  return "UNKNOWN";
}

/* ---------- IPinfo Lite ---------- */
export type IpinfoResult = {
  asn: string | null;
  asName: string | null;
  countryCode: string | null;
};

export async function ipinfoLite(
  ip: string,
  context: ServiceContext,
): Promise<ServiceResult<IpinfoResult>> {
  return safe(async () => {
    const response = await requestJson({
      service: "ipinfo",
      url: `${context.baseUrl}/${encodeURIComponent(ip)}`,
      headers: { authorization: `Bearer ${context.apiKey}` },
      timeoutMs: context.timeoutMs,
      fetchImpl: context.fetchImpl,
      sleep: context.sleep,
    });
    const failure = classify<IpinfoResult>(
      response.status,
      response.retryAfterMs,
    );
    if (failure) return failure;
    const body = (response.json ?? {}) as Record<string, unknown>;
    return {
      status: "OK",
      data: {
        asn: (body.asn as string) ?? null,
        asName: (body.as_name as string) ?? null,
        countryCode: (body.country_code as string) ?? null,
      },
    };
  });
}

/* ---------- ANY.RUN (optional, paid API plans only) ---------- */
export type AnyRunResult = {
  taskId: string;
  verdict: ReputationVerdict;
  threatLevel: string | null;
  tags: string[];
};

/**
 * Uploads a file to the ANY.RUN sandbox and waits briefly for a report.
 * Request format follows ANY.RUN's documented v1 API (POST /analysis with a
 * multipart "file" field, "Authorization: API-Key <key>"); it has not been
 * exercised against the live service from this project yet.
 */
export async function submitAnyRunFile(
  file: { bytes: Buffer; fileName: string },
  context: ServiceContext & { pollBudgetMs: number },
): Promise<ServiceResult<AnyRunResult>> {
  return safe(async () => {
    const form = new FormData();
    form.set("obj_type", "file");
    form.set(
      "file",
      new Blob([new Uint8Array(file.bytes)]),
      file.fileName.replace(/[^\w.\-]/g, "_").slice(0, 120) || "sample",
    );
    form.set("opt_privacy_type", "bylink");
    const submit = await requestJson({
      service: "anyrun",
      url: `${context.baseUrl}/analysis`,
      method: "POST",
      headers: { authorization: `API-Key ${context.apiKey}` },
      body: form,
      timeoutMs: Math.max(context.timeoutMs, 30_000),
      retries: 0,
      fetchImpl: context.fetchImpl,
    });
    const failure = classify<AnyRunResult>(submit.status, submit.retryAfterMs);
    if (failure)
      return failure.status === "NOT_FOUND"
        ? { status: "ERROR", error: "HTTP_404" }
        : failure;
    const taskId = (submit.json as { data?: { taskid?: string } })?.data
      ?.taskid;
    if (!taskId || !/^[\w-]{6,64}$/.test(taskId))
      return { status: "ERROR", error: "INTEGRATION_BAD_RESPONSE" };
    const sleep =
      context.sleep ??
      ((ms: number) => new Promise((resolve) => setTimeout(resolve, ms)));
    let waited = 0;
    while (waited + 15_000 <= context.pollBudgetMs) {
      await sleep(15_000);
      waited += 15_000;
      const report = await requestJson({
        service: "anyrun",
        url: `${context.baseUrl}/analysis/${taskId}`,
        headers: { authorization: `API-Key ${context.apiKey}` },
        timeoutMs: context.timeoutMs,
        fetchImpl: context.fetchImpl,
        sleep: context.sleep,
      });
      const failed = classify<AnyRunResult>(report.status, report.retryAfterMs);
      if (failed)
        return failed.status === "NOT_FOUND"
          ? {
              status: "PENDING",
              data: { taskId, verdict: "UNKNOWN", threatLevel: null, tags: [] },
            }
          : failed;
      const data = (
        report.json as {
          data?: {
            status?: string;
            analysis?: {
              scores?: { verdict?: { threatLevelText?: string } };
              tags?: { tag?: string }[];
            };
          };
        }
      )?.data;
      if (data?.status !== "done") continue;
      const level = data.analysis?.scores?.verdict?.threatLevelText ?? null;
      const verdict: ReputationVerdict = /malicious/i.test(level ?? "")
        ? "MALICIOUS"
        : /suspicious/i.test(level ?? "")
          ? "SUSPICIOUS"
          : /no threats/i.test(level ?? "")
            ? "CLEAN"
            : "UNKNOWN";
      return {
        status: "OK",
        data: {
          taskId,
          verdict,
          threatLevel: level,
          tags: (data.analysis?.tags ?? [])
            .flatMap((item) => (item.tag ? [item.tag] : []))
            .slice(0, 20),
        },
      };
    }
    return {
      status: "PENDING",
      data: { taskId, verdict: "UNKNOWN", threatLevel: null, tags: [] },
    };
  });
}
