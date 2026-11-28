import { isIP } from "node:net";
import { headerValues } from "../headers-core";

/*
 * Local header parsing for the header-analysis stage. These are observations
 * from untrusted headers. Independent SPF/DKIM/DMARC verification and IP
 * reputation are separate actions that need external tools.
 */

export type AuthMethodResult = "PASS" | "FAIL" | "NONE" | "UNKNOWN";

const AUTH_VALUE_MAP: Record<string, AuthMethodResult> = {
  pass: "PASS",
  fail: "FAIL",
  softfail: "FAIL",
  permerror: "FAIL",
  hardfail: "FAIL",
  none: "NONE",
  neutral: "UNKNOWN",
  temperror: "UNKNOWN",
  policy: "UNKNOWN",
};

export function receiverAuthResults(value: string | null | undefined) {
  const raw = value || "";
  const read = (method: string) => {
    const match = raw.match(
      new RegExp(`(?:^|[;\\s])${method}\\s*=\\s*([a-z_-]+)`, "i"),
    );
    if (!match) return { result: "UNKNOWN" as AuthMethodResult, raw: null };
    const reported = match[1].toLowerCase();
    return { result: AUTH_VALUE_MAP[reported] ?? "UNKNOWN", raw: reported };
  };
  return { spf: read("spf"), dkim: read("dkim"), dmarc: read("dmarc") };
}

function ipv4ToInt(ip: string) {
  return ip.split(".").reduce((sum, part) => sum * 256 + Number(part), 0);
}
function inV4(ip: string, base: string, bits: number) {
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (ipv4ToInt(ip) & mask) >>> 0 === (ipv4ToInt(base) & mask) >>> 0;
}
const NON_PUBLIC_V4: [string, number][] = [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.0.2.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 3],
];

/** Public, globally routable addresses only; private, loopback, and documentation ranges are excluded. */
export function isPublicIp(ip: string) {
  const version = isIP(ip);
  if (version === 4)
    return !NON_PUBLIC_V4.some(([base, bits]) => inV4(ip, base, bits));
  if (version === 6) {
    const lower = ip.toLowerCase();
    return !(
      lower === "::" ||
      lower === "::1" ||
      /^fe[89ab]/.test(lower) ||
      /^f[cd]/.test(lower) ||
      lower.startsWith("2001:db8") ||
      lower.startsWith("::ffff:")
    );
  }
  return false;
}

export function extractIps(value: string) {
  const found = new Set<string>();
  for (const match of value.matchAll(/(?:\d{1,3}\.){3}\d{1,3}/g))
    if (isIP(match[0]) === 4) found.add(match[0]);
  for (const match of value.matchAll(
    /(?:IPv6:)?([0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7})/gi,
  )) {
    const candidate = match[1];
    if (isIP(candidate) === 6) found.add(candidate.toLowerCase());
  }
  return [...found];
}

export type ReceivedHop = {
  index: number;
  from: string | null;
  by: string | null;
  ips: string[];
  publicIps: string[];
  timestamp: string | null;
};

export function parseReceivedChain(captured: unknown): ReceivedHop[] {
  return headerValues(captured, "received").map((value, index) => {
    const flat = value.replace(/\s+/g, " ").trim();
    const semicolon = flat.lastIndexOf(";");
    const date =
      semicolon >= 0 ? new Date(flat.slice(semicolon + 1).trim()) : null;
    const ips = extractIps(flat);
    return {
      index,
      from: flat.match(/\bfrom\s+([^\s;()]+)/i)?.[1] ?? null,
      by: flat.match(/\bby\s+([^\s;()]+)/i)?.[1] ?? null,
      ips,
      publicIps: ips.filter(isPublicIp),
      timestamp:
        date && !Number.isNaN(date.getTime()) ? date.toISOString() : null,
    };
  });
}

/**
 * Heuristic origin: the first public IP in the oldest Received hop that has
 * one (Received headers are prepended, so the oldest is last). Recorded as a
 * heuristic, since earlier hops can be forged by the sender.
 */
export function originIp(hops: ReceivedHop[]) {
  for (const hop of [...hops].reverse())
    if (hop.publicIps.length)
      return { ip: hop.publicIps[0], hopIndex: hop.index };
  return null;
}

export function addressDomain(value: string | null | undefined) {
  if (!value) return null;
  const address =
    value.match(/<\s*([^<>\s]+@[^<>\s]+)\s*>/)?.[1] ||
    value.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i)?.[0];
  return address?.split("@")[1]?.toLowerCase().replace(/\.$/, "") || null;
}

export function defangUrl(url: string) {
  return url
    .replace(/^http(s?):\/\//i, (_, s) => `hxxp${s}://`)
    .replace(/\./g, "[.]");
}

export function urlHost(url: string) {
  try {
    return new URL(url).hostname.toLowerCase().replace(/\.$/, "");
  } catch {
    return null;
  }
}
