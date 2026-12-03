import { promises as dnsPromises } from "node:dns";
import { authenticate } from "mailauth";
import { captureHeaders, headerValues } from "../../headers-core";
import { ipToken, smtpContext, type SmtpContextGap } from "../header-core";
import type { AuthVerification } from "../tools/external";
import { requestJson, type FetchLike } from "./http";

/*
 * Independent SPF, DKIM, and DMARC verification of the original message
 * against live DNS (mailauth, MIT). Only the sender's domains are looked
 * up; the message itself never leaves the server.
 *
 * SPF is evaluated now, not at delivery time, using the IP that connected
 * to the receiving server as recorded in its Received header; DNS records
 * may have changed since delivery. That limitation is reported with the result.
 */

export type DnsResolver = (name: string, rrtype: string) => Promise<unknown>;

const TYPE_CODES: Record<string, number> = {
  A: 1,
  NS: 2,
  CNAME: 5,
  MX: 15,
  TXT: 16,
  AAAA: 28,
};

/** DNS-over-HTTPS (JSON API) resolver returning the same shapes as dns.promises.resolve. */
export function dohResolver(url: string, fetchImpl?: FetchLike): DnsResolver {
  return async (name, rrtype) => {
    const type = rrtype.toUpperCase();
    const response = await requestJson({
      service: "doh",
      url: `${url}?name=${encodeURIComponent(name)}&type=${type}`,
      headers: { accept: "application/dns-json" },
      timeoutMs: 5_000,
      fetchImpl,
    });
    const body = response.json as {
      Status?: number;
      Answer?: { type: number; data: string }[];
    };
    const notFound = () =>
      Object.assign(new Error(`queryTxt ENOTFOUND ${name}`), {
        code: "ENOTFOUND",
      });
    // Only a DNS "name does not exist" answer means absence. An HTTP error or
    // any other DNS status is a resolver failure, never a missing record.
    if (response.status === 200 && body?.Status === 3) throw notFound();
    if (response.status !== 200 || body?.Status !== 0)
      throw Object.assign(new Error("DNS server failure"), {
        code: "ESERVFAIL",
      });
    const answers = (body.Answer ?? []).filter(
      (item) => item.type === TYPE_CODES[type],
    );
    if (!answers.length)
      throw Object.assign(new Error(`ENODATA ${name}`), { code: "ENODATA" });
    if (type === "TXT")
      return answers.map((item) =>
        [...item.data.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((match) =>
          match[1].replace(/\\(.)/g, "$1"),
        ),
      );
    if (type === "MX")
      return answers.map((item) => {
        const [priority, exchange] = item.data.split(/\s+/);
        return {
          priority: Number(priority),
          exchange: exchange.replace(/\.$/, ""),
        };
      });
    return answers.map((item) => item.data.replace(/\.$/, ""));
  };
}

export const systemResolver: DnsResolver = (name, rrtype) =>
  dnsPromises.resolve(name, rrtype);

type Mechanism = AuthVerification["spf"];
type Method = "spf" | "dkim" | "dmarc";
/** DNS lookups are attributed to the method that needs them; "arc" is the trust-anchor check. */
type Lookup = Method | "arc";
function normalize(result: string | undefined): Mechanism {
  const value = (result ?? "").toLowerCase();
  if (value === "pass") return "PASS";
  if (["fail", "softfail", "permerror", "policy"].includes(value))
    return "FAIL";
  if (value === "none") return "NONE";
  return "UNKNOWN"; // neutral, temperror, missing
}

/*
 * Safeguards shared by every SPF/DKIM/DMARC check (local Deep Check, AI Deep
 * Check, Basic Analysis SPF):
 *  - per-query timeout, a hard cap on queries per check, and an overall
 *    deadline after which outstanding queries are cancelled (system resolver)
 *    or aborted by their own HTTP timeout (DoH), and no new query is sent;
 *  - only "name does not exist" (ENOTFOUND) and "no record of this type"
 *    (ENODATA) count as a real absence; any other DNS error makes the affected
 *    method UNKNOWN, whatever mailauth concluded;
 *  - the resolver health check runs before and, if any absence was seen, after
 *    the check, so a resolver that breaks mid-check is not read as absence;
 *  - the sender's local part never enters a DNS query: SPF is evaluated for
 *    postmaster@<domain>, and a policy that expands the local part (%{l}, %{s})
 *    is reported as UNKNOWN;
 *  - ARC and BIMI are disabled (BIMI is mailauth's only HTTP path).
 */
export const AUTH_DNS_QUERY_TIMEOUT_MS = 5_000;
export const AUTH_VERIFY_TIMEOUT_MS = 20_000;
/** SPF alone is capped at 10 lookups by mailauth (RFC 7208); this bounds DKIM keys and DMARC too. */
export const AUTH_DNS_MAX_QUERIES = 30;
/** IANA-reserved name (RFC 2606), used only to check the resolver answers. */
export const AUTH_DNS_HEALTH_NAME = "example.com";
const ABSENCE_CODES = new Set(["ENOTFOUND", "ENODATA"]);

export type AuthResolver = { resolve: DnsResolver; cancel?: () => void };

/** A fresh resolver per check, so a deadline cancels only that check's queries. */
export function authResolver(
  config: { resolver: "system" | "doh"; dohUrl: string },
  fetchImpl?: FetchLike,
): AuthResolver {
  if (config.resolver === "doh")
    return { resolve: dohResolver(config.dohUrl, fetchImpl) };
  const resolver = new dnsPromises.Resolver({
    timeout: AUTH_DNS_QUERY_TIMEOUT_MS,
    tries: 1,
  });
  return {
    resolve: (name, rrtype) => resolver.resolve(name, rrtype),
    cancel: () => resolver.cancel(),
  };
}

const dnsError = (code: string) => Object.assign(new Error(code), { code });

function withTimeout<T>(work: Promise<T>, ms: number, code: string) {
  let timer: ReturnType<typeof setTimeout> | undefined;
  return Promise.race([
    work,
    new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(dnsError(code)), ms);
    }),
  ]).finally(() => clearTimeout(timer));
}

function methodOf(name: string, arcKeys: Set<string>): Lookup {
  const lower = name.toLowerCase().replace(/\.$/, "");
  if (lower.startsWith("_dmarc.")) return "dmarc";
  if (arcKeys.has(lower)) return "arc";
  if (lower.includes("._domainkey.")) return "dkim";
  return "spf";
}

/** Key names (selector._domainkey.domain) named by the message's ARC headers. */
function arcKeyNames(headers: unknown) {
  const names = new Set<string>();
  for (const name of ["arc-seal", "arc-message-signature"])
    for (const value of headerValues(headers, name)) {
      const tag = (key: string) =>
        value
          .match(new RegExp(`(?:^|;)\\s*${key}\\s*=\\s*([^;\\s]+)`, "i"))?.[1]
          ?.toLowerCase();
      const selector = tag("s");
      const domain = tag("d");
      if (selector && domain) names.add(`${selector}._domainkey.${domain}`);
    }
  return names;
}

/** Matches %{l...} and %{s...} in either case; %% is a literal percent. */
const LOCAL_PART_MACRO = /(^|[^%])(%%)*%\{[ls]/i;

type GuardState = {
  queries: number;
  closed: boolean;
  absences: number;
  failed: Partial<Record<Lookup, string>>;
  localPartMacro: boolean;
  arcKeys: Set<string>;
};

type Limits = {
  queryTimeoutMs: number;
  verifyTimeoutMs: number;
  maxQueries: number;
};
const DEFAULT_LIMITS: Limits = {
  queryTimeoutMs: AUTH_DNS_QUERY_TIMEOUT_MS,
  verifyTimeoutMs: AUTH_VERIFY_TIMEOUT_MS,
  maxQueries: AUTH_DNS_MAX_QUERIES,
};

function guarded(
  base: AuthResolver,
  state: GuardState,
  limits: Limits = DEFAULT_LIMITS,
): DnsResolver {
  return async (name, rrtype) => {
    const method = methodOf(name, state.arcKeys);
    if (state.closed) throw dnsError("ECANCELLED");
    if (++state.queries > limits.maxQueries) {
      state.failed[method] ??= "DNS_QUERY_LIMIT";
      throw dnsError("EQUERYLIMIT");
    }
    try {
      const answer = await withTimeout(
        base.resolve(name, rrtype),
        limits.queryTimeoutMs,
        "ETIMEOUT",
      );
      if (state.closed) throw dnsError("ECANCELLED");
      if (rrtype.toUpperCase() === "TXT" && Array.isArray(answer))
        for (const record of answer) {
          const text = Array.isArray(record) ? record.join("") : String(record);
          if (/^v=spf1(\s|$)/i.test(text) && LOCAL_PART_MACRO.test(text))
            state.localPartMacro = true;
        }
      return answer;
    } catch (error) {
      const code =
        (error as { code?: unknown })?.code &&
        typeof (error as { code?: unknown }).code === "string"
          ? (error as { code: string }).code
          : "EUNKNOWN";
      if (ABSENCE_CODES.has(code)) state.absences++;
      else
        state.failed[method] ??= `DNS_${code.replace(/^E/, "")}`.slice(0, 40);
      throw error;
    }
  };
}

async function resolverHealthy(base: AuthResolver, limits = DEFAULT_LIMITS) {
  try {
    const health = await withTimeout(
      base.resolve(AUTH_DNS_HEALTH_NAME, "A"),
      limits.queryTimeoutMs,
      "ETIMEOUT",
    );
    return Array.isArray(health) && health.length > 0;
  } catch {
    return false;
  }
}

/** The sender's domain only; the local part never leaves MailShield. A null sender ("<>") has none. */
export function envelopeDomain(returnPath: string | null | undefined) {
  const address = returnPath?.replace(/[<>\s]/g, "") ?? "";
  const at = address.lastIndexOf("@");
  const domain = at > 0 ? address.slice(at + 1).toLowerCase() : "";
  return /^[a-z0-9.-]{1,253}$/.test(domain) && domain.includes(".")
    ? domain
    : null;
}

/** The header block of the original message, unfolded and bounded (headers-core limits). */
export function headersFromRaw(raw: Buffer) {
  const text = raw.subarray(0, 256 * 1024).toString("latin1");
  const end = text.search(/\r?\n\r?\n/);
  const block = end >= 0 ? text.slice(0, end) : text;
  const fields: { name: string; value: string }[] = [];
  for (const line of block.split(/\r?\n/)) {
    if (/^[ \t]/.test(line) && fields.length)
      fields[fields.length - 1].value += ` ${line.trim()}`;
    else {
      const colon = line.indexOf(":");
      if (colon > 0)
        fields.push({
          name: line.slice(0, colon).trim(),
          value: line.slice(colon + 1).trim(),
        });
    }
  }
  return captureHeaders(fields);
}

/**
 * Receiving servers whose ARC seal MailShield accepts as the trust anchor for
 * the SMTP context: the seal domain, its ARC-Message-Signature domain, and the
 * authserv-id in its ARC-Authentication-Results must all match.
 */
export const TRUSTED_ARC_SEALERS = [
  { domain: "google.com", authservId: "mx.google.com" },
] as const;

export type SmtpTrustGap =
  | SmtpContextGap
  | "NO_VALID_RETURN_PATH"
  | "NO_TRUSTED_ARC_SEAL"
  | "ARC_DNS_FAILURE"
  | "UNTRUSTED_ARC_SEALER"
  | "NO_SEALED_CLIENT_IP"
  | "RETURN_PATH_MISMATCH";

export type TrustedSmtp =
  | {
      trusted: true;
      ip: string;
      envelopeDomain: string;
      sealedBy: string;
      receivedBy: string | null;
    }
  | { trusted: false; reason: SmtpTrustGap };

type ArcResult = {
  status?: { result?: string };
  signature?: { signingDomain?: string } | false;
  authenticationResults?: {
    mta?: string;
    spf?: { comment?: string; smtp?: { mailfrom?: string } };
  };
  chain?: { "arc-seal"?: { parsed?: { d?: { value?: string } } } }[];
};

/**
 * The SMTP context is accepted only from a cryptographically verified ARC set
 * that the receiving server itself sealed (newest instance, seal and message
 * signature by a TRUSTED_ARC_SEALERS domain, mailauth result "pass"). Header
 * text alone never establishes it. From that sealed set come the connecting IP
 * (its SPF comment) and the envelope domain (smtp.mailfrom). The Received
 * entry hop and the Return-Path must agree with them; anything else is
 * untrusted and SPF is UNKNOWN. Same rule for every source: a Gmail Add-on
 * message normally carries Google's seal; an uploaded file has a trusted
 * context only if it carries a valid one.
 */
export function sealedSmtpContext(
  arc: ArcResult | undefined,
  headers: unknown,
  arcLookupFailed: boolean,
): TrustedSmtp {
  const returnPaths = headerValues(headers, "return-path");
  const domain =
    returnPaths.length === 1 ? envelopeDomain(returnPaths[0]) : null;
  if (!domain) return { trusted: false, reason: "NO_VALID_RETURN_PATH" };
  if (arc?.status?.result !== "pass")
    return {
      trusted: false,
      reason: arcLookupFailed ? "ARC_DNS_FAILURE" : "NO_TRUSTED_ARC_SEAL",
    };
  const sealDomain =
    arc.chain?.[arc.chain.length - 1]?.[
      "arc-seal"
    ]?.parsed?.d?.value?.toLowerCase();
  const signatureDomain = (
    arc.signature ? arc.signature.signingDomain : ""
  )?.toLowerCase();
  const results = arc.authenticationResults;
  const sealer = TRUSTED_ARC_SEALERS.find(
    (item) =>
      item.domain === sealDomain &&
      item.domain === signatureDomain &&
      item.authservId === results?.mta?.toLowerCase(),
  );
  if (!sealer) return { trusted: false, reason: "UNTRUSTED_ARC_SEALER" };
  const sealedIp = ipToken(
    results?.spf?.comment?.match(
      /designates?\s+(\S+)\s+as\s+permitted\s+sender/i,
    )?.[1] ?? "",
  );
  const sealedDomain = envelopeDomain(results?.spf?.smtp?.mailfrom);
  if (!sealedIp || !sealedDomain)
    return { trusted: false, reason: "NO_SEALED_CLIENT_IP" };
  if (sealedDomain !== domain)
    return { trusted: false, reason: "RETURN_PATH_MISMATCH" };
  // Consistency only: the receiver's entry hop must name the same IP.
  const received = smtpContext(headers);
  if (!received.trusted) return { trusted: false, reason: received.reason };
  if (received.ip !== sealedIp)
    return { trusted: false, reason: "SMTP_CONTEXT_CONFLICT" };
  return {
    trusted: true,
    ip: sealedIp,
    envelopeDomain: domain,
    sealedBy: sealer.domain,
    receivedBy: received.receivedBy,
  };
}

export type AuthCheck =
  | {
      status: "UNAVAILABLE";
      reason: "DNS_RESOLVER_UNAVAILABLE" | "AUTH_VERIFY_TIMEOUT" | "DNS_ERROR";
    }
  | {
      /** COMPLETE: all three methods have a definite result. */
      status: "COMPLETE" | "PARTIAL";
      data: AuthVerification;
      /** Why each UNKNOWN method could not be determined. */
      unknown: Partial<Record<Method, string>>;
      smtp: TrustedSmtp;
    };

/**
 * Retrospective check of the original message against current DNS. This is
 * not the check the receiving server did at delivery: DNS records may have
 * changed since, and the result is labeled as such.
 *
 * Pass 1 verifies DKIM, DMARC (DKIM only) and the ARC trust anchor, with no
 * SMTP context. Pass 2, only when the anchor holds, adds SPF for the sealed
 * IP and postmaster@<envelope domain>. Without it, SPF is UNKNOWN and DKIM is
 * still reported on its own.
 */
export async function checkEmailAuthentication(
  raw: Buffer,
  base: AuthResolver,
  /** Tests only. */
  limits: Limits = DEFAULT_LIMITS,
): Promise<AuthCheck> {
  if (!(await resolverHealthy(base, limits)))
    return { status: "UNAVAILABLE", reason: "DNS_RESOLVER_UNAVAILABLE" };
  // Trust decisions read the same bytes mailauth verifies, never a separately
  // supplied header list.
  const headers = headersFromRaw(raw);
  const state: GuardState = {
    queries: 0,
    closed: false,
    absences: 0,
    failed: {},
    localPartMacro: false,
    arcKeys: arcKeyNames(headers),
  };
  const resolver = guarded(base, state, limits);
  const work = (async () => {
    const first = await runMailauth(
      raw,
      { clientIp: null, mailFrom: null, helo: null, arc: true },
      resolver,
    );
    const smtp = sealedSmtpContext(
      first.arc,
      headers,
      Boolean(state.failed.arc),
    );
    const final = smtp.trusted
      ? await runMailauth(
          raw,
          {
            clientIp: smtp.ip,
            mailFrom: `postmaster@${smtp.envelopeDomain}`,
            helo: null,
            arc: false,
          },
          resolver,
        )
      : first;
    return { smtp, final };
  })();
  work.catch(() => undefined); // may settle after the deadline
  let outcome: Awaited<typeof work>;
  try {
    outcome = await withTimeout(
      work,
      limits.verifyTimeoutMs,
      "AUTH_VERIFY_TIMEOUT",
    );
  } catch (error) {
    const timedOut = (error as Error)?.message === "AUTH_VERIFY_TIMEOUT";
    return {
      status: "UNAVAILABLE",
      reason: timedOut ? "AUTH_VERIFY_TIMEOUT" : "DNS_ERROR",
    };
  } finally {
    // No query is sent after this point; outstanding system queries are cancelled.
    state.closed = true;
    base.cancel?.();
  }
  if (state.absences && !(await resolverHealthy(base, limits)))
    return { status: "UNAVAILABLE", reason: "DNS_RESOLVER_UNAVAILABLE" };

  const { smtp, final } = outcome;
  const unknown: Partial<Record<Method, string>> = {};
  if (!smtp.trusted) unknown.spf = smtp.reason;
  else if (state.localPartMacro) unknown.spf = "SPF_POLICY_USES_LOCAL_PART";
  else if (state.failed.spf) unknown.spf = state.failed.spf;
  if (state.failed.dkim) unknown.dkim = state.failed.dkim;
  if (state.failed.dmarc) unknown.dmarc = state.failed.dmarc;
  const result = { ...final.verification };
  for (const method of ["spf", "dkim"] as const)
    if (unknown[method]) result[method] = "UNKNOWN";
  // DMARC PASS needs a definitive, aligned SPF or DKIM pass.
  if (
    !unknown.dmarc &&
    result.dmarc === "PASS" &&
    !(final.alignedDkim && result.dkim === "PASS") &&
    !(final.alignedSpf && result.spf === "PASS")
  )
    unknown.dmarc = "NO_DEFINITIVE_ALIGNED_PASS";
  // Any other DMARC result is not definite while SPF or DKIM is unknown.
  if (
    !unknown.dmarc &&
    result.dmarc !== "PASS" &&
    (result.spf === "UNKNOWN" || result.dkim === "UNKNOWN")
  )
    unknown.dmarc = "DEPENDS_ON_UNKNOWN_SPF_OR_DKIM";
  if (unknown.dmarc) result.dmarc = "UNKNOWN";
  for (const method of ["spf", "dkim", "dmarc"] as const)
    if (result[method] === "UNKNOWN") unknown[method] ??= "NOT_DETERMINED";
  result.aligned =
    result.dmarc === "PASS"
      ? true
      : result.dmarc === "UNKNOWN"
        ? null
        : result.aligned;
  result.details = {
    ...result.details,
    timing: "RETROSPECTIVE",
    dnsQueries: Math.min(state.queries, limits.maxQueries),
    smtpContext: smtp.trusted
      ? { ip: smtp.ip, sealedBy: smtp.sealedBy, receivedBy: smtp.receivedBy }
      : { unavailable: smtp.reason },
    unknown,
  };
  return {
    status: Object.keys(unknown).length ? "PARTIAL" : "COMPLETE",
    data: result,
    unknown,
    smtp,
  };
}

/**
 * SPF only, for metadata-only Basic Analysis: needs the connecting IP (from
 * smtpContext), the envelope sender's domain, and HELO. No message bytes are
 * used. Same safeguards as checkEmailAuthentication.
 */
export async function verifySpfOnly(
  input: { clientIp: string; mailFrom: string; helo: string | null },
  base: AuthResolver,
): Promise<"PASS" | "FAIL" | "NONE" | "UNKNOWN"> {
  const domain = envelopeDomain(input.mailFrom);
  if (!domain || !(await resolverHealthy(base))) return "UNKNOWN";
  const state: GuardState = {
    queries: 0,
    closed: false,
    absences: 0,
    failed: {},
    localPartMacro: false,
    arcKeys: new Set(),
  };
  const { spf } = await import("mailauth/lib/spf");
  const work = spf({
    ip: input.clientIp,
    sender: `postmaster@${domain}`,
    helo: input.helo ?? undefined,
    mta: "mailshield.verify",
    resolver: guarded(base, state) as never,
  }) as Promise<{ status?: { result?: string } } | undefined>;
  work.catch(() => undefined);
  try {
    const result = await withTimeout(
      work,
      AUTH_VERIFY_TIMEOUT_MS,
      "AUTH_VERIFY_TIMEOUT",
    );
    if (state.failed.spf || state.localPartMacro) return "UNKNOWN";
    if (state.absences && !(await resolverHealthy(base))) return "UNKNOWN";
    return normalize(result?.status?.result);
  } catch {
    return "UNKNOWN";
  } finally {
    state.closed = true;
    base.cancel?.();
  }
}

/** Low-level mailauth call, without safeguards; use checkEmailAuthentication. */
export async function verifyEmailAuthentication(
  raw: Buffer,
  input: {
    clientIp: string | null;
    mailFrom: string | null;
    helo: string | null;
  },
  resolver: DnsResolver,
): Promise<AuthVerification> {
  return (await runMailauth(raw, { ...input, arc: false }, resolver))
    .verification;
}

async function runMailauth(
  raw: Buffer,
  input: {
    clientIp: string | null;
    mailFrom: string | null;
    helo: string | null;
    arc: boolean;
  },
  resolver: DnsResolver,
) {
  const result = await authenticate(raw, {
    ip: input.clientIp ?? undefined,
    helo: input.helo ?? undefined,
    sender: input.mailFrom ?? undefined,
    mta: "mailshield.verify",
    resolver: resolver as never,
    disableArc: !input.arc,
    disableBimi: true,
  });
  const dkimResults = (result.dkim?.results ?? []) as {
    status?: { result?: string; comment?: string; aligned?: string | false };
  }[];
  // A signature whose body hash or signature does not verify means the
  // message was altered or forged: FAIL, even though the library labels it
  // "neutral" in lenient mode.
  const brokenSignature = (item: (typeof dkimResults)[number]) =>
    item.status?.result === "neutral" &&
    /body hash did not verify|signature did not verify|bad signature/i.test(
      item.status?.comment ?? "",
    );
  const dkim = dkimResults.some((item) => item.status?.result === "pass")
    ? "PASS"
    : dkimResults.some(brokenSignature)
      ? "FAIL"
      : dkimResults.length
        ? normalize(dkimResults[0]?.status?.result)
        : "NONE";
  // Without the connecting IP, SPF cannot be evaluated: UNKNOWN, never PASS.
  const spfResult = result.spf as
    { status?: { result?: string } } | false | undefined;
  const spf =
    input.clientIp && spfResult
      ? normalize(spfResult.status?.result)
      : "UNKNOWN";
  const dmarcStatus =
    (result.dmarc as
      | {
          status?: { result?: string };
          alignment?: {
            spf?: { result?: unknown };
            dkim?: { result?: unknown };
          };
        }
      | false) || null;
  const dmarc = dmarcStatus ? normalize(dmarcStatus.status?.result) : "UNKNOWN";
  const aligned = dmarcStatus?.alignment
    ? Boolean(
        dmarcStatus.alignment.spf?.result || dmarcStatus.alignment.dkim?.result,
      )
    : null;
  const signingDomains = dkimResults.flatMap((item) => {
    const domain = (item as { signingDomain?: string }).signingDomain;
    return domain ? [domain] : [];
  });
  const verification: AuthVerification = {
    spf,
    dkim,
    dmarc,
    aligned,
    details: {
      clientIp: input.clientIp,
      mailFromDomain: input.mailFrom?.split("@").pop() ?? null,
      // An unsigned message yields one placeholder result with no signing
      // domain; count only real signatures.
      dkimSignatures: signingDomains.length,
      dkimDomains: signingDomains.slice(0, 5),
      limitation:
        "Checked retrospectively against current DNS at analysis time, not at delivery time; records may have changed since delivery.",
    },
  };
  return {
    verification,
    alignedSpf: Boolean(dmarcStatus?.alignment?.spf?.result),
    alignedDkim: Boolean(dmarcStatus?.alignment?.dkim?.result),
    arc: result.arc as ArcResult | undefined,
  };
}
