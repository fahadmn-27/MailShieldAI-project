/*
 * External security tools (Phase 4 wires the real APIs). Every call returns
 * a status. Only OK carries a verdict; UNAVAILABLE / RATE_LIMITED / ERROR
 * are coverage gaps and are never interpreted as safe.
 */

export type ExternalStatus = "OK" | "UNAVAILABLE" | "RATE_LIMITED" | "ERROR";
export type ReputationVerdict =
  "MALICIOUS" | "SUSPICIOUS" | "CLEAN" | "UNKNOWN";

export type ExternalResult<T> = {
  status: ExternalStatus;
  /** Gap reason when status is not OK. */
  reason?:
    | "TOOL_NOT_INTEGRATED"
    | "NOT_CONFIGURED"
    | "CONSENT_REQUIRED"
    | "SERVICE_UNAVAILABLE"
    | "RATE_LIMITED"
    | "TOOL_ERROR";
  /** Which service answered, e.g. "virustotal" or "mock.virustotal". */
  source: string;
  /** True when the result is simulated test data, never a real API answer. */
  simulated: boolean;
  data?: T;
};

export type AuthVerification = {
  spf: "PASS" | "FAIL" | "NONE" | "UNKNOWN";
  dkim: "PASS" | "FAIL" | "NONE" | "UNKNOWN";
  dmarc: "PASS" | "FAIL" | "NONE" | "UNKNOWN";
  aligned: boolean | null;
};
export type IpReputation = {
  verdict: ReputationVerdict;
  country: string | null;
  asn: string | null;
  abuseScore: number | null;
};
export type UrlReputation = {
  verdict: ReputationVerdict;
  detections: number | null;
  finalUrl: string | null;
};
export type FileReputation = {
  verdict: ReputationVerdict;
  detections: number | null;
  label: string | null;
};
export type SandboxReport = { verdict: ReputationVerdict; behaviors: string[] };

export interface ExternalToolBackend {
  mode: "unavailable" | "mock" | "live";
  verifyAuthentication(input: {
    senderDomain: string | null;
    originIp: string | null;
    hasOriginal: boolean;
  }): Promise<ExternalResult<AuthVerification>>;
  lookupIp(ip: string): Promise<ExternalResult<IpReputation>>;
  checkUrl(url: string): Promise<ExternalResult<UrlReputation>>;
  lookupHash(sha256: string): Promise<ExternalResult<FileReputation>>;
  submitSandbox(sha256: string): Promise<ExternalResult<SandboxReport>>;
}

const unavailable = <T>(
  source: string,
  reason: ExternalResult<T>["reason"] = "TOOL_NOT_INTEGRATED",
): ExternalResult<T> => ({
  status: "UNAVAILABLE",
  reason,
  source,
  simulated: false,
});

/** Production default until Phase 4: every external tool reports "not integrated". */
export const unavailableBackend: ExternalToolBackend = {
  mode: "unavailable",
  verifyAuthentication: async () => unavailable("dns"),
  lookupIp: async () => unavailable("ipinfo+abuseipdb"),
  checkUrl: async () => unavailable("virustotal+urlscan"),
  lookupHash: async () => unavailable("virustotal"),
  submitSandbox: async () => unavailable("anyrun", "NOT_CONFIGURED"),
};

/** The EICAR antivirus test file: harmless by design, flagged by every scanner. */
export const EICAR_SHA256 =
  "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

export type MockFixtures = {
  auth?: Record<string, AuthVerification>;
  ips?: Record<string, IpReputation>;
  urls?: Record<string, UrlReputation>;
  hashes?: Record<string, FileReputation>;
  /** Simulate failures: every call for these tools fails with this status. */
  failures?: Partial<
    Record<
      "auth" | "ip" | "url" | "hash" | "sandbox",
      "UNAVAILABLE" | "RATE_LIMITED" | "ERROR"
    >
  >;
};

export const DEFAULT_MOCK_FIXTURES: MockFixtures = {
  auth: {
    "sender.example": {
      spf: "PASS",
      dkim: "PASS",
      dmarc: "PASS",
      aligned: true,
    },
    "external.example": {
      spf: "FAIL",
      dkim: "FAIL",
      dmarc: "FAIL",
      aligned: false,
    },
  },
  ips: {
    "8.8.4.4": {
      verdict: "CLEAN",
      country: "US",
      asn: "AS15169",
      abuseScore: 0,
    },
    "45.155.205.233": {
      verdict: "MALICIOUS",
      country: "NL",
      asn: "AS0000",
      abuseScore: 100,
    },
  },
  urls: {
    "https://xn--paypl-3ve.example/login": {
      verdict: "MALICIOUS",
      detections: 14,
      finalUrl: "https://xn--paypl-3ve.example/login",
    },
    "https://news.sender.example/update": {
      verdict: "CLEAN",
      detections: 0,
      finalUrl: "https://news.sender.example/update",
    },
  },
  hashes: {
    [EICAR_SHA256]: {
      verdict: "MALICIOUS",
      detections: 60,
      label: "EICAR-Test-File",
    },
  },
};

/**
 * Deterministic simulated backend for tests and the evaluation harness.
 * Unknown indicators return UNKNOWN (never CLEAN), and every result is
 * marked simulated so it can never be mistaken for a real API answer.
 */
export function mockBackend(
  fixtures: MockFixtures = DEFAULT_MOCK_FIXTURES,
): ExternalToolBackend {
  const answer = <T>(
    tool: keyof NonNullable<MockFixtures["failures"]>,
    source: string,
    data: T,
  ): ExternalResult<T> => {
    const failure = fixtures.failures?.[tool];
    if (failure)
      return {
        status: failure,
        reason:
          failure === "RATE_LIMITED"
            ? "RATE_LIMITED"
            : failure === "ERROR"
              ? "TOOL_ERROR"
              : "SERVICE_UNAVAILABLE",
        source: `mock.${source}`,
        simulated: true,
      };
    return { status: "OK", source: `mock.${source}`, simulated: true, data };
  };
  return {
    mode: "mock",
    verifyAuthentication: async ({ senderDomain, hasOriginal }) =>
      hasOriginal
        ? answer(
            "auth",
            "dns",
            fixtures.auth?.[senderDomain ?? ""] ?? {
              spf: "UNKNOWN",
              dkim: "UNKNOWN",
              dmarc: "UNKNOWN",
              aligned: null,
            },
          )
        : {
            status: "UNAVAILABLE",
            reason: "SERVICE_UNAVAILABLE",
            source: "mock.dns",
            simulated: true,
          },
    lookupIp: async (ip) =>
      answer(
        "ip",
        "ipinfo+abuseipdb",
        fixtures.ips?.[ip] ?? {
          verdict: "UNKNOWN",
          country: null,
          asn: null,
          abuseScore: null,
        },
      ),
    checkUrl: async (url) =>
      answer(
        "url",
        "virustotal+urlscan",
        fixtures.urls?.[url] ?? {
          verdict: "UNKNOWN",
          detections: null,
          finalUrl: null,
        },
      ),
    lookupHash: async (sha) =>
      answer(
        "hash",
        "virustotal",
        fixtures.hashes?.[sha] ?? {
          verdict: "UNKNOWN",
          detections: null,
          label: null,
        },
      ),
    submitSandbox: async () =>
      fixtures.failures?.sandbox
        ? answer("sandbox", "anyrun", {
            verdict: "UNKNOWN" as ReputationVerdict,
            behaviors: [],
          })
        : {
            status: "UNAVAILABLE",
            reason: "NOT_CONFIGURED",
            source: "mock.anyrun",
            simulated: true,
          },
  };
}

/** Mocks are refused in production so simulated data can never reach real users. */
export function configuredBackend(
  env: Record<string, string | undefined> = process.env,
): ExternalToolBackend {
  if (env.PLAYBOOK_TOOL_MODE === "mock" && env.NODE_ENV !== "production")
    return mockBackend();
  return unavailableBackend;
}
