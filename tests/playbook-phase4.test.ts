import test from "node:test";
import {
  TEST_ARC_KEY_NAME,
  TEST_ARC_KEY_RECORD,
  sealAsGmail,
} from "./fixtures/gmail-arc";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync } from "node:crypto";
import { requestJson } from "../lib/playbook/integrations/http";
import {
  MemoryCache,
  MemoryRateLimiter,
} from "../lib/playbook/integrations/infra";
import {
  integrationConfig,
  integrationStatus,
} from "../lib/playbook/integrations/config";
import {
  abuseVerdict,
  vtUrlId,
  vtVerdict,
} from "../lib/playbook/integrations/services";
import {
  combineVerdicts,
  createLiveBackend,
  isSensitiveUrl,
  type Consent,
} from "../lib/playbook/integrations/live-backend";
import {
  dohResolver,
  verifyEmailAuthentication,
  type DnsResolver,
} from "../lib/playbook/integrations/email-auth";
import {
  staticScan,
  zipEntryNames,
} from "../lib/playbook/integrations/static-scan";
import { configuredToolMode } from "../lib/playbook/tools/external";
import { PHISHING_PLAYBOOK } from "../lib/playbook/definition";
import { createAgentExecutors } from "../lib/playbook/agent/executor";
import { runInvestigationInMemory } from "../lib/playbook/agent/in-memory";
import { ScriptedAnalystProvider } from "../lib/playbook/agent/providers/scripted";
import { SCENARIOS, scenarioContext } from "../evaluation/playbook-scenarios";

/* ---------- Fakes: no network, no paid calls ---------- */
type Call = {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: unknown;
};
type Route = (
  call: Call,
) =>
  | { status: number; json?: unknown; headers?: Record<string, string> }
  | Promise<never>;

function fakeFetch(route: Route) {
  const calls: Call[] = [];
  const fetchImpl = async (input: string, init?: RequestInit) => {
    const headers = Object.fromEntries(
      Object.entries((init?.headers ?? {}) as Record<string, string>).map(
        ([key, value]) => [key.toLowerCase(), value],
      ),
    );
    const call = {
      url: input,
      method: init?.method ?? "GET",
      headers,
      body: init?.body,
    };
    calls.push(call);
    const reply = await route(call);
    return new Response(
      reply.json === undefined ? "" : JSON.stringify(reply.json),
      { status: reply.status, headers: reply.headers },
    );
  };
  return { calls, fetchImpl };
}
const noSleep = async () => {};
const ENV = {
  VIRUSTOTAL_API_KEY: "vt-secret-key",
  URLSCAN_API_KEY: "us-secret-key",
  ABUSEIPDB_API_KEY: "ab-secret-key",
  IPINFO_TOKEN: "ip-secret-key",
  ANYRUN_API_KEY: "ar-secret-key",
};
const ALL: Consent = { lookups: true, urlSubmission: true, fileUpload: true };
function backend(
  route: Route,
  consent: Consent = ALL,
  env: Record<string, string> = ENV,
  resolver?: DnsResolver,
) {
  const fake = fakeFetch(route);
  const instance = createLiveBackend({
    config: integrationConfig(env),
    cache: new MemoryCache(),
    limiter: new MemoryRateLimiter(),
    consent,
    userId: "user-1",
    fetchImpl: fake.fetchImpl,
    resolver,
    sleep: noSleep,
  });
  return { ...fake, instance };
}

const vtStats = (malicious: number, harmless = 60) => ({
  data: {
    attributes: {
      last_analysis_stats: {
        malicious,
        suspicious: 0,
        harmless,
        undetected: 10,
      },
    },
  },
});
const abuse = (score: number, reports = 0, isTor = false) => ({
  data: {
    ipAddress: "8.8.4.4",
    abuseConfidenceScore: score,
    totalReports: reports,
    countryCode: "US",
    isTor,
    usageType: "Data Center",
  },
});

/* ---------- HTTP client ---------- */
test("the HTTP client retries network errors and 5xx once, never 4xx or 429, and times out", async () => {
  let attempts = 0;
  const flaky = fakeFetch(() =>
    ++attempts === 1 ? { status: 503 } : { status: 200, json: { ok: true } },
  );
  assert.deepEqual(
    (
      await requestJson({
        service: "x",
        url: "https://x.test",
        fetchImpl: flaky.fetchImpl,
        sleep: noSleep,
      })
    ).json,
    { ok: true },
  );
  assert.equal(flaky.calls.length, 2);

  const limited = fakeFetch(() => ({
    status: 429,
    headers: { "retry-after": "30" },
  }));
  const result = await requestJson({
    service: "x",
    url: "https://x.test",
    fetchImpl: limited.fetchImpl,
    sleep: noSleep,
  });
  assert.deepEqual(
    [result.status, result.retryAfterMs, limited.calls.length],
    [429, 30_000, 1],
  );

  const notFound = fakeFetch(() => ({ status: 404 }));
  await requestJson({
    service: "x",
    url: "https://x.test",
    fetchImpl: notFound.fetchImpl,
    sleep: noSleep,
  });
  assert.equal(notFound.calls.length, 1);

  const down = fakeFetch(() => ({ status: 500 }));
  await assert.rejects(
    () =>
      requestJson({
        service: "x",
        url: "https://x.test",
        fetchImpl: down.fetchImpl,
        sleep: noSleep,
      }),
    /INTEGRATION_SERVER/,
  );
  // AbortSignal.timeout timers do not keep Node alive; hold the loop open while waiting.
  const hanging = async (_url: string, init?: RequestInit) =>
    new Promise<Response>((_, reject) => {
      const keepAlive = setTimeout(() => {}, 5_000);
      init?.signal?.addEventListener("abort", () => {
        clearTimeout(keepAlive);
        reject(Object.assign(new Error("t"), { name: "TimeoutError" }));
      });
    });
  await assert.rejects(
    () =>
      requestJson({
        service: "x",
        url: "https://x.test",
        fetchImpl: hanging,
        timeoutMs: 20,
        retries: 0,
      }),
    /INTEGRATION_TIMEOUT/,
  );
});

/* ---------- Configuration and consent ---------- */
test("keys come only from the server environment; tool mode defaults to live and refuses mocks in production", () => {
  assert.deepEqual(integrationStatus({}), {
    virustotal: false,
    urlscan: false,
    abuseipdb: false,
    ipinfo: false,
    anyrun: false,
    emailAuthentication: true,
  });
  assert.equal(integrationStatus(ENV).virustotal, true);
  assert.deepEqual(integrationConfig({}).virustotal.limits, {
    perMinute: 4,
    perDay: 500,
  });
  assert.equal(configuredToolMode({}), "live");
  assert.equal(
    configuredToolMode({ PLAYBOOK_TOOL_MODE: "mock", NODE_ENV: "production" }),
    "live",
  );
  assert.equal(
    configuredToolMode({ PLAYBOOK_TOOL_MODE: "mock", NODE_ENV: "test" }),
    "mock",
  );
  assert.equal(
    configuredToolMode({ PLAYBOOK_TOOL_MODE: "unavailable" }),
    "unavailable",
  );
});

test("without lookup consent or keys, nothing is sent and the result is a gap, never safe", async () => {
  const noConsent = backend(() => ({ status: 200, json: abuse(0) }), {
    lookups: false,
    urlSubmission: false,
    fileUpload: false,
  });
  const ip = await noConsent.instance.lookupIp("8.8.4.4");
  assert.deepEqual(
    [ip.status, ip.reason, ip.data],
    ["UNAVAILABLE", "CONSENT_REQUIRED", undefined],
  );
  assert.equal(
    (await noConsent.instance.lookupHash("a".repeat(64))).reason,
    "CONSENT_REQUIRED",
  );
  assert.equal(noConsent.calls.length, 0);

  const noKeys = backend(() => ({ status: 200, json: abuse(0) }), ALL, {});
  assert.equal(
    (await noKeys.instance.lookupIp("8.8.4.4")).reason,
    "NOT_CONFIGURED",
  );
  assert.equal(
    (await noKeys.instance.checkUrl("https://a.example/")).reason,
    "NOT_CONFIGURED",
  );
  assert.equal(noKeys.calls.length, 0);
});

/* ---------- VirusTotal ---------- */
test("VirusTotal lookups send only a URL hash or file hash with the key header, and unseen means UNKNOWN", async () => {
  const url = "https://login.example/reset?token=abc";
  const vt = backend(
    (call) =>
      call.url.includes("/files/")
        ? { status: 404 }
        : { status: 200, json: vtStats(5) },
    { ...ALL, urlSubmission: false },
  );
  const result = await vt.instance.checkUrl(url);
  assert.equal(result.data?.verdict, "MALICIOUS");
  assert.equal(
    vt.calls[0].url,
    `https://www.virustotal.com/api/v3/urls/${createHash("sha256").update(new URL(url).href).digest("hex")}`,
  );
  assert.equal(vt.calls[0].headers["x-apikey"], "vt-secret-key");
  assert(
    !vt.calls.some((call) => call.url.includes("login.example")),
    "the URL itself is never sent for a lookup",
  );
  const file = await vt.instance.lookupHash("b".repeat(64));
  assert.deepEqual([file.status, file.data?.verdict], ["OK", "UNKNOWN"]);
  assert.equal(
    vt.calls[1].url,
    `https://www.virustotal.com/api/v3/files/${"b".repeat(64)}`,
  );
  assert.equal(
    vtUrlId("https://A.example"),
    createHash("sha256").update("https://a.example/").digest("hex"),
  );
  assert.deepEqual(
    [
      vtVerdict({ malicious: 2 }, 2),
      vtVerdict({ malicious: 1 }, 2),
      vtVerdict({ harmless: 5 }, 2),
      vtVerdict({}, 2),
    ],
    ["MALICIOUS", "SUSPICIOUS", "CLEAN", "UNKNOWN"],
  );
});

/* ---------- AbuseIPDB and IPinfo ---------- */
test("IP reputation comes from AbuseIPDB with geolocation from IPinfo; low scores stay UNKNOWN", async () => {
  const ip = backend((call) =>
    call.url.startsWith("https://api.abuseipdb.com")
      ? { status: 200, json: abuse(80, 40) }
      : {
          status: 200,
          json: { asn: "AS15169", as_name: "Google LLC", country_code: "US" },
        },
  );
  const result = await ip.instance.lookupIp("8.8.4.4");
  assert.deepEqual(
    [result.status, result.source, result.data?.verdict, result.data?.asn],
    ["OK", "abuseipdb+ipinfo", "MALICIOUS", "AS15169 Google LLC"],
  );
  const abuseCall = ip.calls.find((call) => call.url.includes("abuseipdb"))!;
  assert.equal(
    abuseCall.url,
    "https://api.abuseipdb.com/api/v2/check?ipAddress=8.8.4.4&maxAgeInDays=90",
  );
  assert.equal(abuseCall.headers.key, "ab-secret-key");
  const infoCall = ip.calls.find((call) => call.url.includes("ipinfo"))!;
  assert.deepEqual(
    [infoCall.url, infoCall.headers.authorization],
    ["https://api.ipinfo.io/lite/8.8.4.4", "Bearer ip-secret-key"],
  );
  const t = { abuseSuspicious: 25, abuseMalicious: 75 };
  assert.deepEqual(
    [
      abuseVerdict(abuse(0).data as never, t),
      abuseVerdict(abuse(10, 2).data as never, t),
      abuseVerdict(abuse(40, 9).data as never, t),
      abuseVerdict(abuse(0, 0, true).data as never, t),
    ],
    ["NO_REPORTED_ABUSE", "UNKNOWN", "SUSPICIOUS", "SUSPICIOUS"],
  );
  // Geolocation alone is not reputation: without AbuseIPDB the lookup is a gap.
  const onlyGeo = backend((call) =>
    call.url.includes("abuseipdb")
      ? { status: 500 }
      : { status: 200, json: { asn: "AS1" } },
  );
  const gap = await onlyGeo.instance.lookupIp("8.8.4.4");
  assert.deepEqual(
    [gap.status, gap.reason, gap.data],
    ["ERROR", "SERVICE_UNAVAILABLE", undefined],
  );
});

/* ---------- Caching, rate limits, cooldowns ---------- */
test("results are cached, limits are enforced before calling, and a 429 pauses the service", async () => {
  const cached = backend(() => ({ status: 200, json: vtStats(0) }), {
    ...ALL,
    urlSubmission: false,
  });
  await cached.instance.lookupHash("c".repeat(64));
  await cached.instance.lookupHash("c".repeat(64));
  assert.equal(cached.calls.length, 1, "second lookup served from cache");

  const limited = backend(() => ({ status: 200, json: vtStats(0) }));
  for (let i = 0; i < 4; i++)
    assert.equal(
      (await limited.instance.lookupHash(String(i).repeat(64))).status,
      "OK",
    );
  const fifth = await limited.instance.lookupHash("9".repeat(64));
  assert.deepEqual(
    [fifth.status, fifth.reason],
    ["RATE_LIMITED", "RATE_LIMITED"],
  );
  assert.equal(
    limited.calls.length,
    4,
    "the free-tier limit (4/min) is enforced locally",
  );

  const throttled = backend(() => ({
    status: 429,
    headers: { "retry-after": "120" },
  }));
  assert.equal(
    (await throttled.instance.lookupHash("d".repeat(64))).status,
    "RATE_LIMITED",
  );
  assert.equal(
    (await throttled.instance.lookupHash("e".repeat(64))).status,
    "RATE_LIMITED",
  );
  assert.equal(
    throttled.calls.length,
    1,
    "no further calls during the cooldown",
  );

  const broken = backend(() => ({ status: 401 }));
  assert.equal(
    (await broken.instance.lookupHash("f".repeat(64))).reason,
    "NOT_CONFIGURED",
    "an invalid key is a configuration gap",
  );
});

/* ---------- urlscan.io and sensitive URLs ---------- */
test("URLs are submitted only privately, only with consent, and never when they look personal", async () => {
  const route: Route = (call) => {
    if (call.url.includes("virustotal")) return { status: 404 };
    if (call.url.endsWith("/scan/"))
      return {
        status: 200,
        json: { uuid: "11111111-2222-3333-4444-555555555555" },
      };
    return {
      status: 200,
      json: {
        verdicts: { overall: { malicious: true, score: 100 } },
        page: { url: "https://final.example/" },
      },
    };
  };
  const withConsent = backend(route);
  const scanned = await withConsent.instance.checkUrl(
    "https://news.example/update",
    { allowSubmission: true },
  );
  assert.deepEqual(
    [
      scanned.data?.verdict,
      scanned.data?.submitted,
      scanned.data?.sources?.urlscan,
    ],
    ["MALICIOUS", true, "OK"],
  );
  const submit = withConsent.calls.find((call) => call.url.endsWith("/scan/"))!;
  assert.deepEqual(JSON.parse(String(submit.body)), {
    url: "https://news.example/update",
    visibility: "private",
  });
  assert.equal(submit.headers["api-key"], "us-secret-key");

  const noRunConsent = backend(route);
  const notAsked = await noRunConsent.instance.checkUrl(
    "https://news.example/update",
  );
  assert.equal(notAsked.data?.sources?.urlscan, "NOT_REQUESTED");
  assert.equal(
    notAsked.data?.verdict,
    "UNKNOWN",
    "not found on VirusTotal and not scanned: unknown, not clean",
  );
  assert(!noRunConsent.calls.some((call) => call.url.includes("urlscan")));

  const consentOff = backend(route, { ...ALL, urlSubmission: false });
  assert.equal(
    (
      await consentOff.instance.checkUrl("https://news.example/update", {
        allowSubmission: true,
      })
    ).data?.sources?.urlscan,
    "CONSENT_REQUIRED",
  );

  const sensitive = backend(route);
  const personal = await sensitive.instance.checkUrl(
    "https://bank.example/reset?token=9f8e7d",
    { allowSubmission: true },
  );
  assert.equal(personal.data?.sources?.urlscan, "SKIPPED_SENSITIVE_URL");
  assert(!sensitive.calls.some((call) => call.url.includes("urlscan")));

  for (const url of [
    "https://a.example/r?email=user@example.net",
    "https://a.example/u/user@example.net",
    "https://a.example/p/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
    "https://user:pw@a.example/",
    "https://a.example/login?session=1",
  ])
    assert.equal(isSensitiveUrl(url), true, url);
  for (const url of [
    "https://news.example/update",
    "https://shop.example/products/blue-shirt?page=2",
  ])
    assert.equal(isSensitiveUrl(url), false, url);
  assert.deepEqual(
    [
      combineVerdicts(["CLEAN", "MALICIOUS"]),
      combineVerdicts(["CLEAN", "UNKNOWN"]),
      combineVerdicts(["CLEAN"]),
      combineVerdicts([]),
    ],
    ["MALICIOUS", "UNKNOWN", "CLEAN", "UNKNOWN"],
  );
});

test("a pending urlscan result is not a verdict", async () => {
  const pending = backend((call) =>
    call.url.includes("virustotal")
      ? { status: 404 }
      : call.url.endsWith("/scan/")
        ? {
            status: 200,
            json: { uuid: "11111111-2222-3333-4444-555555555555" },
          }
        : { status: 404 },
  );
  const result = await pending.instance.checkUrl(
    "https://news.example/update",
    { allowSubmission: true },
  );
  assert.deepEqual(
    [result.data?.verdict, result.data?.sources?.urlscan],
    ["UNKNOWN", "PENDING"],
  );
});

/* ---------- ANY.RUN ---------- */
test("files are uploaded to the sandbox only with run consent, a per-request flag, and a key", async () => {
  let loaded = 0;
  const input = {
    sha256: "a".repeat(64),
    fileName: "invoice.pdf.exe",
    loadBytes: async () => (loaded++, Buffer.from("MZ test")),
  };
  const route: Route = (call) =>
    call.method === "POST"
      ? { status: 200, json: { data: { taskid: "task-123456" } } }
      : {
          status: 200,
          json: {
            data: {
              status: "done",
              analysis: {
                scores: { verdict: { threatLevelText: "Malicious activity" } },
                tags: [{ tag: "trojan" }],
              },
            },
          },
        };
  const blocked = backend(route, { ...ALL, fileUpload: false });
  assert.equal(
    (await blocked.instance.submitSandbox(input, { allowUpload: true })).reason,
    "CONSENT_REQUIRED",
  );
  assert.equal(
    (await backend(route).instance.submitSandbox(input, { allowUpload: false }))
      .reason,
    "CONSENT_REQUIRED",
  );
  assert.equal(
    (
      await backend(route, ALL, {
        ...ENV,
        ANYRUN_API_KEY: "",
      }).instance.submitSandbox(input, { allowUpload: true })
    ).reason,
    "NOT_CONFIGURED",
  );
  assert.equal(
    loaded,
    0,
    "file bytes are not even loaded without consent and a key",
  );

  const allowed = backend(route);
  const report = await allowed.instance.submitSandbox(input, {
    allowUpload: true,
  });
  assert.deepEqual(
    [report.data?.verdict, report.data?.taskId, report.data?.behaviors],
    ["MALICIOUS", "task-123456", ["trojan"]],
  );
  const upload = allowed.calls[0];
  assert.deepEqual(
    [upload.url, upload.headers.authorization],
    ["https://api.any.run/v1/analysis", "API-Key ar-secret-key"],
  );
  assert(upload.body instanceof FormData);
  assert.equal(loaded, 1);
});

test("API keys never appear in results returned to the agent", async () => {
  const everything = backend((call) =>
    call.url.includes("abuseipdb")
      ? { status: 500 }
      : { status: 200, json: vtStats(1) },
  );
  const results = [
    await everything.instance.lookupIp("8.8.4.4"),
    await everything.instance.checkUrl("https://a.example/"),
    await everything.instance.lookupHash("1".repeat(64)),
  ];
  const text = JSON.stringify(results);
  for (const value of Object.values(ENV)) assert(!text.includes(value));
});

/* ---------- Independent SPF, DKIM, DMARC ---------- */
async function signedMessage(body = "Hello\r\n") {
  const { dkimSign } = await import("mailauth/lib/dkim/sign");
  const { privateKey, publicKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
  // As delivered by Gmail: its MX entry hop, the envelope sender, then the
  // DKIM signature, then Gmail's ARC seal (test key).
  const message = Buffer.from(
    `Received: from origin.example (origin.example [8.8.4.4]) by mx.google.com with ESMTPS; Mon, 28 Sep 2026 10:00:01 +0000\r\nReturn-Path: <bounce@sender.example>\r\nFrom: Team <team@sender.example>\r\nTo: user@example.net\r\nSubject: Update\r\nMessage-ID: <x@sender.example>\r\nDate: Mon, 28 Sep 2026 10:00:00 +0000\r\n\r\n${body}`,
  );
  const signed = await dkimSign(message, {
    signatureData: [
      {
        signingDomain: "sender.example",
        selector: "s1",
        privateKey: privateKey.export({ type: "pkcs8", format: "pem" }),
      },
    ],
  });
  const zone: Record<string, string[][]> = {
    "s1._domainkey.sender.example:TXT": [
      [
        `v=DKIM1; k=rsa; p=${publicKey.export({ type: "spki", format: "der" }).toString("base64")}`,
      ],
    ],
    "sender.example:TXT": [["v=spf1 ip4:8.8.4.4 -all"]],
    "_dmarc.sender.example:TXT": [["v=DMARC1; p=reject"]],
  };
  const resolver: DnsResolver = async (name, rr) => {
    // A working resolver answers the health check (see checkEmailAuthentication).
    if (name === "example.com" && rr === "A") return ["192.0.2.1"];
    if (name === TEST_ARC_KEY_NAME) return TEST_ARC_KEY_RECORD;
    const value = zone[`${name}:${rr}`];
    if (!value)
      throw Object.assign(new Error("ENOTFOUND"), { code: "ENOTFOUND" });
    return value;
  };
  return {
    raw: await sealAsGmail(
      Buffer.concat([Buffer.from(signed.signatures), message]),
      { ip: "8.8.4.4", mailFrom: "bounce@sender.example" },
    ),
    resolver,
  };
}

test("SPF, DKIM, and DMARC are verified independently against DNS", async () => {
  const { raw, resolver } = await signedMessage();
  const envelope = {
    clientIp: "8.8.4.4",
    mailFrom: "bounce@sender.example",
    helo: "mail.sender.example",
  };
  const pass = await verifyEmailAuthentication(raw, envelope, resolver);
  assert.deepEqual(
    [pass.spf, pass.dkim, pass.dmarc, pass.aligned],
    ["PASS", "PASS", "PASS", true],
  );

  const tampered = Buffer.from(raw.toString().replace("Hello", "Pay now"));
  const spoofed = await verifyEmailAuthentication(
    tampered,
    { ...envelope, clientIp: "203.0.113.9" },
    resolver,
  );
  assert.deepEqual(
    [spoofed.spf, spoofed.dkim, spoofed.dmarc],
    ["FAIL", "FAIL", "FAIL"],
  );

  const noIp = await verifyEmailAuthentication(
    raw,
    { ...envelope, clientIp: null },
    resolver,
  );
  assert.equal(
    noIp.spf,
    "UNKNOWN",
    "SPF cannot be evaluated without the connecting IP",
  );

  const failingDns: DnsResolver = async () => {
    throw Object.assign(new Error("SERVFAIL"), { code: "ESERVFAIL" });
  };
  const dnsDown = await verifyEmailAuthentication(raw, envelope, failingDns);
  assert(
    ![dnsDown.spf, dnsDown.dkim, dnsDown.dmarc].includes("PASS"),
    "a DNS failure never yields PASS",
  );

  // The live backend takes the SMTP context from the message's own verified seal.
  const live = backend(() => ({ status: 500 }), ALL, ENV, resolver);
  const verified = await live.instance.verifyAuthentication({
    raw,
    senderDomain: "sender.example",
  });
  assert.deepEqual(
    [verified.status, verified.source, verified.data?.dmarc],
    ["OK", "dns", "PASS"],
  );
  assert.equal(
    (
      await live.instance.verifyAuthentication({
        raw: null,
        senderDomain: "x",
      })
    ).reason,
    "INPUT_UNAVAILABLE",
  );
});

test("the DNS-over-HTTPS resolver returns standard record shapes", async () => {
  const doh = fakeFetch((call) =>
    call.url.includes("type=TXT")
      ? {
          status: 200,
          json: { Status: 0, Answer: [{ type: 16, data: '"v=spf1 " "-all"' }] },
        }
      : { status: 200, json: { Status: 3 } },
  );
  const resolve = dohResolver(
    "https://cloudflare-dns.com/dns-query",
    doh.fetchImpl,
  );
  assert.deepEqual(await resolve("sender.example", "TXT"), [
    ["v=spf1 ", "-all"],
  ]);
  await assert.rejects(
    () => resolve("missing.example", "MX"),
    (error: { code?: string }) => error.code === "ENOTFOUND",
  );
  assert.equal(
    doh.calls[0].url,
    "https://cloudflare-dns.com/dns-query?name=sender.example&type=TXT",
  );
});

/* ---------- Static analysis ---------- */
function zip(entries: { name: string; encrypted?: boolean }[]) {
  return Buffer.concat(
    entries.map(({ name, encrypted }) => {
      const header = Buffer.alloc(30);
      header.write("PK\u0003\u0004", 0, "latin1");
      header.writeUInt16LE(encrypted ? 1 : 0, 6);
      header.writeUInt16LE(Buffer.byteLength(name), 26);
      return Buffer.concat([header, Buffer.from(name)]);
    }),
  );
}

test("static analysis finds risky structure without executing anything", () => {
  const ids = (
    bytes: Buffer,
    name: string,
    mime = "application/octet-stream",
  ) => staticScan(bytes, name, mime).findings.map((item) => item.id);
  assert.deepEqual(
    ids(Buffer.from("MZ\x90\x00 fake pe", "latin1"), "invoice.pdf"),
    ["type_mismatch", "executable_content"],
  );
  assert(
    ids(
      zip([
        { name: "[Content_Types].xml" },
        { name: "word/document.xml" },
        { name: "word/vbaProject.bin" },
      ]),
      "report.docm",
    ).includes("office_macros"),
  );
  assert.equal(
    staticScan(zip([{ name: "word/document.xml" }]), "report.docx", "x")
      .trueType,
    "ooxml-word",
  );
  assert.deepEqual(
    ids(
      zip([{ name: "payload.js" }, { name: "readme.txt", encrypted: true }]),
      "files.zip",
    ),
    ["archive_executable", "encrypted_archive"],
  );
  assert.deepEqual(
    ids(
      Buffer.from(
        "%PDF-1.7 /OpenAction << /S /JavaScript /JS (app.alert(1)) >>",
      ),
      "doc.pdf",
    ),
    ["pdf_javascript", "pdf_auto_action"],
  );
  assert(
    ids(
      Buffer.from(
        '<html><form action="https://x.example"><input type="password"></form><script>atob("x")</script>',
      ),
      "invoice.html",
    ).includes("html_credential_form"),
  );
  assert(
    ids(
      Buffer.from("{\\rtf1 {\\object\\objemb {\\objdata 0105}}}"),
      "letter.rtf",
    ).includes("rtf_embedded_object"),
  );
  assert.deepEqual(
    ids(Buffer.from("Meeting notes for Thursday."), "notes.txt"),
    [],
  );
  assert.deepEqual(zipEntryNames(zip([{ name: "a" }, { name: "b" }])).names, [
    "a",
    "b",
  ]);
});

/* ---------- End to end through the agent ---------- */
test("an agent investigation uses the live integrations within stage restrictions, and consent changes coverage, not safety", async () => {
  const { raw, resolver } = await signedMessage(
    "Here is the monthly update.\r\n",
  );
  const normal = SCENARIOS.find((item) => item.id === "normal")!;
  const base = scenarioContext({ ...normal, originIp: "8.8.4.4" });
  const context = {
    ...base,
    loadRaw: async () => ({ ...(await base.loadRaw()), bytes: raw }),
  } as typeof base;
  const route: Route = (call) => {
    if (call.url.includes("abuseipdb")) return { status: 200, json: abuse(0) };
    if (call.url.includes("ipinfo"))
      return { status: 200, json: { asn: "AS15169", country_code: "US" } };
    if (call.url.includes("virustotal"))
      return { status: 200, json: vtStats(0) };
    return { status: 404 };
  };
  const consenting = backend(
    route,
    { lookups: true, urlSubmission: false, fileUpload: false },
    ENV,
    resolver,
  );
  const result = await runInvestigationInMemory(
    context,
    createAgentExecutors(
      PHISHING_PLAYBOOK.stages,
      new ScriptedAnalystProvider(),
      consenting.instance,
    ),
  );
  assert.equal(result.verdict, "BENIGN");
  assert.deepEqual(result.coverage.securityGaps, []);
  const sources = new Set(
    result.stages.flatMap((stage) => stage.evidence.map((item) => item.source)),
  );
  for (const source of ["dns", "abuseipdb+ipinfo", "virustotal"])
    assert(sources.has(source), source);
  assert(
    !consenting.calls.some(
      (call) => call.url.includes("urlscan") || call.url.includes("any.run"),
    ),
    "no submission without run consent",
  );
  // External calls happen only in the stages whose playbook tools allow them.
  const toolStages = result.events
    .filter(
      (event) =>
        event.type === "TOOL_CALLED" &&
        ["lookup_ip_reputation", "check_url_reputation"].includes(
          event.detail.tool as string,
        ),
    )
    .map((event) => event.stageId);
  assert.deepEqual([...new Set(toolStages)].sort(), [
    "header_analysis",
    "url_analysis",
  ]);

  const withoutConsent = backend(
    route,
    { lookups: false, urlSubmission: false, fileUpload: false },
    ENV,
    resolver,
  );
  const gapped = await runInvestigationInMemory(
    context,
    createAgentExecutors(
      PHISHING_PLAYBOOK.stages,
      new ScriptedAnalystProvider(),
      withoutConsent.instance,
    ),
  );
  assert.equal(gapped.verdict, "INCONCLUSIVE");
  assert(
    gapped.coverage.securityGaps.some(
      (gap) => gap.reason === "CONSENT_REQUIRED",
    ),
  );
  assert.equal(withoutConsent.calls.length, 0);
});

/* ---------- Pre-live-test fixes ---------- */
test("no reported abuse is an observation, never CLEAN, and cannot support a CLEAN assessment", async () => {
  const { stageByOrdinal } = await import("../lib/playbook/definition");
  const { createAgentStageExecutor } =
    await import("../lib/playbook/agent/executor");
  const quiet = backend((call) =>
    call.url.includes("abuseipdb")
      ? { status: 200, json: abuse(0) }
      : { status: 200, json: { asn: "AS15169" } },
  );
  const result = await quiet.instance.lookupIp("8.8.4.4");
  assert.equal(result.data?.verdict, "NO_REPORTED_ABUSE");
  assert.equal(
    combineVerdicts(["CLEAN", "NO_REPORTED_ABUSE"]),
    "NO_REPORTED_ABUSE",
  );

  const normal = SCENARIOS.find((item) => item.id === "normal")!;
  const replies: string[] = [];
  const model = {
    provider: "replay",
    model: "x",
    rates: { input: 0, output: 0 },
    startSession: () => {
      let turn = 0;
      return {
        next: async ({
          toolResults,
        }: {
          toolResults?: { content: string }[];
        }) => {
          for (const item of toolResults ?? []) replies.push(item.content);
          turn++;
          const calls =
            turn === 1
              ? [
                  {
                    id: "a",
                    name: "lookup_ip_reputation",
                    args: { ip: "8.8.4.4" },
                  },
                ]
              : turn === 2
                ? [
                    {
                      id: "b",
                      name: "record_action",
                      args: {
                        actionId: "ip_reputation",
                        outcome: "PERFORMED",
                        reason: "NONE",
                        assessment: "CLEAN",
                        summary: "clean",
                        evidenceRefs: ["iprep:8.8.4.4"],
                      },
                    },
                  ]
                : [];
          return {
            text: "",
            toolCalls: calls,
            stop: calls.length ? ("tool_calls" as const) : ("end" as const),
            usage: { inputTokens: 0, outputTokens: 0 },
          };
        },
      };
    },
  };
  const stage = await createAgentStageExecutor(
    stageByOrdinal(PHISHING_PLAYBOOK, 3),
    model,
    quiet.instance,
  )({ ...scenarioContext(normal), priorStages: [] });
  const evidence = stage.evidence.find(
    (item) => item.dedupKey === "iprep:8.8.4.4",
  )!;
  assert.deepEqual(
    [evidence.value, evidence.observation],
    ["NO_REPORTED_ABUSE", "OBSERVED"],
  );
  assert.match(JSON.stringify(evidence.detail), /not proof/);
  assert.match(
    replies[0],
    /not proof the indicator is safe/,
    "the model is told what it means",
  );
  assert.equal(JSON.parse(replies[1]).error, "CLEAN_REQUIRES_CLEAN_EVIDENCE");
});

test("missing SPF, DKIM, or DMARC is recorded as verified absence, never as a pass", async () => {
  const { stageByOrdinal } = await import("../lib/playbook/definition");
  const { createAgentStageExecutor } =
    await import("../lib/playbook/agent/executor");
  // Unsigned message from a domain with no SPF or DMARC record.
  const raw = Buffer.from(
    "From: a@nothing.example\r\nTo: b@example.net\r\nSubject: x\r\nMessage-ID: <m@nothing.example>\r\n\r\nHi\r\n",
  );
  const empty: DnsResolver = async () => {
    throw Object.assign(new Error("ENOTFOUND"), { code: "ENOTFOUND" });
  };
  const verified = await verifyEmailAuthentication(
    raw,
    { clientIp: "8.8.4.4", mailFrom: "a@nothing.example", helo: "x" },
    empty,
  );
  assert.deepEqual(
    [verified.spf, verified.dkim, verified.dmarc],
    ["NONE", "NONE", "NONE"],
  );

  // A healthy resolver with no records for the sender: a real absence. (A
  // resolver that also fails the health check is unavailable, never absence.)
  const emptyButHealthy: DnsResolver = async (name, rr) =>
    name === "example.com" && rr === "A"
      ? ["192.0.2.1"]
      : name === TEST_ARC_KEY_NAME
        ? TEST_ARC_KEY_RECORD
        : empty(name, rr);
  // Delivered through Gmail (sealed), so SPF has a trusted context.
  const sealed = await sealAsGmail(
    Buffer.from(
      "Received: from origin.example (origin.example [8.8.4.4]) by mx.google.com; Mon, 28 Sep 2026 10:00:01 +0000\r\nReturn-Path: <a@nothing.example>\r\n" +
        raw.toString(),
    ),
    { ip: "8.8.4.4", mailFrom: "a@nothing.example", spf: "none" },
  );
  const live = backend(() => ({ status: 500 }), ALL, ENV, emptyButHealthy);
  const normal = SCENARIOS.find((item) => item.id === "normal")!;
  const base = scenarioContext(normal);
  const replies: string[] = [];
  const model = {
    provider: "replay",
    model: "x",
    rates: { input: 0, output: 0 },
    startSession: () => {
      let turn = 0;
      return {
        next: async ({
          toolResults,
        }: {
          toolResults?: { content: string }[];
        }) => {
          for (const item of toolResults ?? []) replies.push(item.content);
          const calls =
            ++turn === 1
              ? [{ id: "a", name: "verify_email_authentication", args: {} }]
              : [];
          return {
            text: "",
            toolCalls: calls,
            stop: calls.length ? ("tool_calls" as const) : ("end" as const),
            usage: { inputTokens: 0, outputTokens: 0 },
          };
        },
      };
    },
  };
  const stage = await createAgentStageExecutor(
    stageByOrdinal(PHISHING_PLAYBOOK, 3),
    model,
    live.instance,
  )({
    ...base,
    loadRaw: async () => ({ ...(await base.loadRaw()), bytes: sealed }),
    priorStages: [],
  });
  for (const method of ["dkim", "dmarc", "spf"]) {
    const item = stage.evidence.find(
      (entry) => entry.dedupKey === `authverify:${method}`,
    )!;
    assert.deepEqual(
      [item.value, item.observation],
      ["VERIFIED_ABSENCE", "OBSERVED"],
      method,
    );
    assert.match(
      JSON.stringify(item.detail),
      /not a successful authentication/,
    );
  }
  assert.match(replies[0], /Verified absence/);
});

test("whitelisted IPs with score 0 but past reports are LOW_RISK: kept as evidence, never CLEAN, and do not block a justified BENIGN", async () => {
  const t = { abuseSuspicious: 25, abuseMalicious: 75 };
  const whitelisted = {
    abuseConfidenceScore: 0,
    totalReports: 239,
    countryCode: "US",
    isTor: false,
    isWhitelisted: true,
    usageType: "Content Delivery Network",
  };
  assert.equal(abuseVerdict(whitelisted, t), "LOW_RISK");
  assert.equal(
    abuseVerdict({ ...whitelisted, isWhitelisted: false }, t),
    "UNKNOWN",
    "reports without a whitelist stay unknown",
  );
  assert.equal(
    abuseVerdict({ ...whitelisted, totalReports: 0 }, t),
    "NO_REPORTED_ABUSE",
  );
  assert.equal(
    abuseVerdict({ ...whitelisted, abuseConfidenceScore: 30 }, t),
    "SUSPICIOUS",
    "a whitelist never overrides a real score",
  );
  assert.equal(combineVerdicts(["CLEAN", "LOW_RISK"]), "LOW_RISK");

  const route: Route = (call) => {
    if (call.url.includes("abuseipdb"))
      return {
        status: 200,
        json: { data: { ...whitelisted, ipAddress: "8.8.4.4" } },
      };
    if (call.url.includes("ipinfo"))
      return { status: 200, json: { asn: "AS15169", country_code: "US" } };
    if (call.url.includes("virustotal"))
      return { status: 200, json: vtStats(0) };
    return { status: 404 };
  };
  const { raw, resolver } = await signedMessage(
    "Here is the monthly update.\r\n",
  );
  const normal = SCENARIOS.find((item) => item.id === "normal")!;
  const base = scenarioContext({ ...normal, originIp: "8.8.4.4" });
  const context = {
    ...base,
    loadRaw: async () => ({ ...(await base.loadRaw()), bytes: raw }),
  } as typeof base;
  const live = backend(
    route,
    { lookups: true, urlSubmission: false, fileUpload: false },
    ENV,
    resolver,
  );
  const result = await runInvestigationInMemory(
    context,
    createAgentExecutors(
      PHISHING_PLAYBOOK.stages,
      new ScriptedAnalystProvider(),
      live.instance,
    ),
  );
  const ip = result.stages
    .flatMap((stage) => stage.evidence)
    .find((item) => item.dedupKey === "iprep:8.8.4.4") as unknown as {
    value: string;
    observation: string;
    detail: {
      totalReports: number;
      abuseScore: number;
      isWhitelisted: boolean;
    };
  };
  assert.deepEqual([ip.value, ip.observation], ["LOW_RISK", "OBSERVED"]);
  assert.deepEqual(
    [ip.detail.totalReports, ip.detail.abuseScore, ip.detail.isWhitelisted],
    [239, 0, true],
  );
  assert.match(JSON.stringify(ip.detail), /not proof the indicator is safe/);
  assert.equal(
    result.verdict,
    "BENIGN",
    "other verified evidence is sufficient",
  );
  assert(!result.coverage.unknownEvidence.includes("iprep:8.8.4.4"));
});
