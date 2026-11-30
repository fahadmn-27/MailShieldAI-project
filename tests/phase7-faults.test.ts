import test from "node:test";
import assert from "node:assert/strict";
import { createLiveBackend } from "../lib/playbook/integrations/live-backend";
import { integrationConfig } from "../lib/playbook/integrations/config";
import {
  MemoryCache,
  MemoryRateLimiter,
} from "../lib/playbook/integrations/infra";
import { PHISHING_PLAYBOOK } from "../lib/playbook/definition";
import {
  createAgentExecutors,
  NO_SUBMISSION_CONSENT,
} from "../lib/playbook/agent/executor";
import { runInvestigationInMemory } from "../lib/playbook/agent/in-memory";
import { ScriptedAnalystProvider } from "../lib/playbook/agent/providers/scripted";
import { SCENARIOS, scenarioContext } from "../evaluation/playbook-scenarios";

/*
 * Phase 7 external-service fault matrix (automated, no network): every live
 * integration through the real backend, with its HTTP layer answering with
 * a fault. A fault must never produce a "safe" answer, retries follow the
 * rules (at most one retry, only for 5xx and network errors), nothing
 * throws, and a whole investigation under faults is never BENIGN.
 */

type Fault =
  | "timeout"
  | "reset"
  | "401"
  | "403"
  | "404"
  | "429"
  | "429-retry-after"
  | "500"
  | "503"
  | "malformed"
  | "empty";
const FAULTS: Fault[] = [
  "timeout",
  "reset",
  "401",
  "403",
  "404",
  "429",
  "429-retry-after",
  "500",
  "503",
  "malformed",
  "empty",
];
const SAFE = ["CLEAN", "NO_REPORTED_ABUSE", "LOW_RISK", "PASS"];

function faultyBackend(fault: Fault) {
  const calls: string[] = [];
  const fetchImpl = async (input: string, init?: RequestInit) => {
    calls.push(new URL(input).host);
    if (fault === "timeout")
      // Never answers; the client's own timeout must abort it. A referenced
      // timer keeps the test process alive while waiting (AbortSignal.timeout
      // timers do not).
      return new Promise<Response>((_, reject) => {
        const keepAlive = setInterval(() => {}, 20);
        init?.signal?.addEventListener("abort", () => {
          clearInterval(keepAlive);
          reject(Object.assign(new Error("aborted"), { name: "TimeoutError" }));
        });
      });
    if (fault === "reset") throw new TypeError("fetch failed: ECONNRESET");
    if (fault === "malformed")
      return new Response("{not json", {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    if (fault === "empty") return new Response("", { status: 200 });
    const status = Number(fault.slice(0, 3));
    return new Response(JSON.stringify({ error: "fault" }), {
      status,
      headers: fault === "429-retry-after" ? { "retry-after": "120" } : {},
    });
  };
  const backend = createLiveBackend({
    config: integrationConfig({
      VIRUSTOTAL_API_KEY: "test-not-a-key",
      URLSCAN_API_KEY: "test-not-a-key",
      ABUSEIPDB_API_KEY: "test-not-a-key",
      IPINFO_TOKEN: "test-not-a-key",
      TI_TIMEOUT_MS: "50",
    }),
    cache: new MemoryCache(),
    limiter: new MemoryRateLimiter(),
    consent: { lookups: true, urlSubmission: true, fileUpload: false },
    userId: "faults",
    fetchImpl: fetchImpl as never,
    resolver: async () => {
      if (fault === "reset" || fault === "timeout")
        throw new Error("DNS failure");
      return { Status: 2, Answer: [] }; // SERVFAIL
    },
    sleep: async () => {},
  });
  return { backend, calls };
}

for (const fault of FAULTS)
  test(`fault "${fault}": every service answers with a gap, never a safe result, within the retry rules`, async () => {
    const { backend, calls } = faultyBackend(fault);
    const results = {
      ip: await backend.lookupIp("198.51.100.7"),
      url: await backend.checkUrl("https://a.example/login", {
        allowSubmission: true,
      }),
      hash: await backend.lookupHash("b".repeat(64)),
      auth: await backend.verifyAuthentication({
        raw: Buffer.from("From: a@a.example\r\n\r\nx"),
        senderDomain: "a.example",
        clientIp: "198.51.100.7",
        mailFrom: "a@a.example",
        helo: "a.example",
      }),
    };
    for (const [name, result] of Object.entries(results)) {
      const data = result.data as Record<string, unknown> | undefined;
      const verdicts = data
        ? [data.verdict, data.spf, data.dkim, data.dmarc].filter(Boolean)
        : [];
      assert(
        !verdicts.some((v) => SAFE.includes(String(v))),
        `${fault} ${name}: ${JSON.stringify(result).slice(0, 200)}`,
      );
      assert.equal(result.simulated, false);
    }
    // Retry rules: per HTTP service, at most two attempts, and only one for 4xx and 429.
    const perHost = calls.reduce<Record<string, number>>(
      (t, h) => ((t[h] = (t[h] ?? 0) + 1), t),
      {},
    );
    const noRetry = [
      "401",
      "403",
      "404",
      "429",
      "429-retry-after",
      "malformed",
      "empty",
    ].includes(fault);
    for (const [host, count] of Object.entries(perHost))
      assert(
        count <= (noRetry ? 3 : 6),
        `${fault}: ${host} called ${count} times`,
      );
  });

test("a whole investigation with every external service failing is never BENIGN and records coverage gaps", async () => {
  const normal = SCENARIOS.find((item) => item.id === "normal")!;
  for (const fault of ["timeout", "503", "429", "401"] as Fault[]) {
    const { backend } = faultyBackend(fault);
    const result = await runInvestigationInMemory(
      scenarioContext(normal),
      createAgentExecutors(
        PHISHING_PLAYBOOK.stages,
        new ScriptedAnalystProvider(),
        backend,
        NO_SUBMISSION_CONSENT,
      ),
    );
    assert.notEqual(result.verdict, "BENIGN", fault);
    assert(
      result.coverage.securityGaps.length > 0 ||
        result.coverage.unknownEvidence.length > 0,
      `${fault}: the failure is visible as a gap`,
    );
  }
});

test("missing credentials give NOT_CONFIGURED gaps and no network call; ANY.RUN stays inactive", async () => {
  let calls = 0;
  const backend = createLiveBackend({
    config: integrationConfig({}),
    cache: new MemoryCache(),
    limiter: new MemoryRateLimiter(),
    consent: { lookups: true, urlSubmission: true, fileUpload: true },
    userId: "no-keys",
    fetchImpl: (async () => {
      calls++;
      throw new Error("must not be called");
    }) as never,
    resolver: async () => ({ Status: 0, Answer: [] }),
    sleep: async () => {},
  });
  for (const result of [
    await backend.lookupIp("198.51.100.7"),
    await backend.checkUrl("https://a.example/", { allowSubmission: true }),
    await backend.lookupHash("c".repeat(64)),
    await backend.submitSandbox(
      {
        sha256: "c".repeat(64),
        fileName: "a.exe",
        loadBytes: async () => Buffer.from("x"),
      },
      { allowUpload: true },
    ),
  ]) {
    assert.notEqual(result.status, "OK");
    assert.equal(result.reason, "NOT_CONFIGURED");
  }
  assert.equal(calls, 0);
});

test("consent withheld: no lookup leaves the process", async () => {
  let calls = 0;
  const backend = createLiveBackend({
    config: integrationConfig({
      VIRUSTOTAL_API_KEY: "k",
      URLSCAN_API_KEY: "k",
      ABUSEIPDB_API_KEY: "k",
      IPINFO_TOKEN: "k",
    }),
    cache: new MemoryCache(),
    limiter: new MemoryRateLimiter(),
    consent: { lookups: false, urlSubmission: false, fileUpload: false },
    userId: "no-consent",
    fetchImpl: (async () => {
      calls++;
      throw new Error("must not be called");
    }) as never,
    resolver: async () => ({ Status: 0, Answer: [] }),
    sleep: async () => {},
  });
  for (const result of [
    await backend.lookupIp("198.51.100.7"),
    await backend.checkUrl("https://a.example/", { allowSubmission: true }),
    await backend.lookupHash("d".repeat(64)),
  ]) {
    assert.notEqual(result.status, "OK");
    assert.equal(result.reason, "CONSENT_REQUIRED");
  }
  assert.equal(calls, 0);
});

test("rate limiter: concurrent investigations never exceed a service's per-minute limit", async () => {
  let virustotal = 0;
  const limiter = new MemoryRateLimiter();
  const make = () =>
    createLiveBackend({
      config: integrationConfig({
        VIRUSTOTAL_API_KEY: "k",
        VIRUSTOTAL_RATE_PER_MINUTE: "4",
      }),
      cache: new MemoryCache(),
      limiter,
      consent: { lookups: true, urlSubmission: false, fileUpload: false },
      userId: "limits",
      fetchImpl: (async (url: string) => {
        if (url.includes("virustotal")) virustotal++;
        return new Response(
          JSON.stringify({
            data: {
              attributes: {
                last_analysis_stats: {
                  malicious: 0,
                  suspicious: 0,
                  harmless: 60,
                  undetected: 5,
                },
              },
            },
          }),
          { status: 200 },
        );
      }) as never,
      resolver: async () => ({ Status: 0, Answer: [] }),
      sleep: async () => {},
    });
  const results = await Promise.all(
    Array.from({ length: 10 }, (_, i) =>
      make().lookupHash(String(i).repeat(64).slice(0, 64)),
    ),
  );
  assert(
    virustotal <= 4,
    `VirusTotal called ${virustotal} times (limit 4/min)`,
  );
  assert(results.filter((r) => r.status === "RATE_LIMITED").length >= 6);
  assert(
    results.every((r) => r.status !== "OK" || r.data?.verdict !== undefined),
  );
});
