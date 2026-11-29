/*
 * HTTP client for external security APIs: per-request timeout, bounded
 * retries with backoff for network errors and 5xx only, a response size
 * cap, and errors that never include request headers or API keys.
 */

export type FetchLike = (
  input: string,
  init?: RequestInit,
) => Promise<Response>;

export type HttpResult = {
  status: number;
  json: unknown;
  /** Milliseconds from a Retry-After header, when present. */
  retryAfterMs: number | null;
};

export class IntegrationError extends Error {
  constructor(
    readonly kind:
      "TIMEOUT" | "NETWORK" | "SERVER" | "TOO_LARGE" | "BAD_RESPONSE",
    readonly service: string,
  ) {
    super(`INTEGRATION_${kind}`);
  }
}

const MAX_BYTES = 2 * 1024 * 1024;

function retryAfter(header: string | null) {
  if (!header) return null;
  const seconds = Number(header);
  if (Number.isFinite(seconds)) return Math.max(0, seconds * 1000);
  const date = Date.parse(header);
  return Number.isFinite(date) ? Math.max(0, date - Date.now()) : null;
}

export async function requestJson(options: {
  service: string;
  url: string;
  method?: "GET" | "POST";
  headers?: Record<string, string>;
  body?: BodyInit;
  timeoutMs?: number;
  retries?: number;
  fetchImpl?: FetchLike;
  sleep?: (ms: number) => Promise<void>;
}): Promise<HttpResult> {
  const fetchImpl = options.fetchImpl ?? (globalThis.fetch as FetchLike);
  const sleep =
    options.sleep ??
    ((ms: number) => new Promise((resolve) => setTimeout(resolve, ms)));
  const attempts = 1 + Math.max(0, Math.min(3, options.retries ?? 1));
  let lastError: IntegrationError = new IntegrationError(
    "NETWORK",
    options.service,
  );
  for (let attempt = 0; attempt < attempts; attempt++) {
    if (attempt > 0) await sleep(400 * 2 ** (attempt - 1));
    let response: Response;
    try {
      response = await fetchImpl(options.url, {
        method: options.method ?? "GET",
        headers: { accept: "application/json", ...options.headers },
        body: options.body,
        signal: AbortSignal.timeout(options.timeoutMs ?? 15_000),
        redirect: "error",
      });
    } catch (error) {
      lastError = new IntegrationError(
        (error as { name?: string })?.name === "TimeoutError"
          ? "TIMEOUT"
          : "NETWORK",
        options.service,
      );
      continue;
    }
    if (response.status >= 500) {
      lastError = new IntegrationError("SERVER", options.service);
      continue;
    }
    const length = Number(response.headers.get("content-length") ?? 0);
    if (length > MAX_BYTES)
      throw new IntegrationError("TOO_LARGE", options.service);
    const text = await response.text();
    if (text.length > MAX_BYTES)
      throw new IntegrationError("TOO_LARGE", options.service);
    let json: unknown = null;
    if (text.trim()) {
      try {
        json = JSON.parse(text);
      } catch {
        if (response.ok)
          throw new IntegrationError("BAD_RESPONSE", options.service);
      }
    }
    return {
      status: response.status,
      json,
      retryAfterMs: retryAfter(response.headers.get("retry-after")),
    };
  }
  throw lastError;
}
