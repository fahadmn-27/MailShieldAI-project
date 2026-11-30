import { promises as dnsPromises } from "node:dns";
import { authenticate } from "mailauth";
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
    if (response.status !== 200 || body?.Status === 3) throw notFound();
    if (body?.Status !== 0)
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
function normalize(result: string | undefined): Mechanism {
  const value = (result ?? "").toLowerCase();
  if (value === "pass") return "PASS";
  if (["fail", "softfail", "permerror", "policy"].includes(value))
    return "FAIL";
  if (value === "none") return "NONE";
  return "UNKNOWN"; // neutral, temperror, missing
}

/**
 * SPF only, for metadata-only Basic Analysis: needs the connecting IP, the
 * envelope sender (Return-Path), and HELO. No message bytes are used.
 */
export async function verifySpfOnly(
  input: { clientIp: string; mailFrom: string; helo: string | null },
  resolver: DnsResolver,
): Promise<"PASS" | "FAIL" | "NONE" | "UNKNOWN"> {
  const { spf } = await import("mailauth/lib/spf");
  const result = (await spf({
    ip: input.clientIp,
    sender: input.mailFrom,
    helo: input.helo ?? undefined,
    mta: "mailshield.verify",
    resolver: resolver as never,
  })) as { status?: { result?: string } } | undefined;
  return normalize(result?.status?.result);
}

export async function verifyEmailAuthentication(
  raw: Buffer,
  input: {
    clientIp: string | null;
    mailFrom: string | null;
    helo: string | null;
  },
  resolver: DnsResolver,
): Promise<AuthVerification> {
  const result = await authenticate(raw, {
    ip: input.clientIp ?? undefined,
    helo: input.helo ?? undefined,
    sender: input.mailFrom ?? undefined,
    mta: "mailshield.verify",
    resolver: resolver as never,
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
  return {
    spf,
    dkim,
    dmarc,
    aligned,
    details: {
      clientIp: input.clientIp,
      mailFrom: input.mailFrom,
      // An unsigned message yields one placeholder result with no signing
      // domain; count only real signatures.
      dkimSignatures: signingDomains.length,
      dkimDomains: signingDomains.slice(0, 5),
      arc:
        (result.arc as { status?: { result?: string } } | undefined)?.status
          ?.result ?? null,
      limitation:
        "SPF is evaluated at analysis time against current DNS, not at delivery time.",
    },
  };
}
