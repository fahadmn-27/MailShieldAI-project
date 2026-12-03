import { firstAddress } from "../address";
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

/** Domain of the first address in a header value (linear time; see lib/address.ts). */
export function addressDomain(value: string | null | undefined) {
  return (
    firstAddress(value)?.split("@")[1]?.toLowerCase().replace(/\.$/, "") || null
  );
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

/*
 * SMTP context for independent SPF verification: the IP that connected to the
 * receiving server, and its HELO name. Shared by every path that checks SPF
 * (local Deep Check, AI Deep Check, Basic Analysis).
 *
 * Trust boundary. Received headers are prepended, so the newest (topmost)
 * ones are written by the receiving server and every header below its entry
 * hop was written by the sender's side and can be forged. The helper reads
 * top-down and stops at the receiver's entry hop: the first header that starts
 * with a "from" clause recording a public peer address. It never reads below
 * it, so headers added by the sender cannot choose the IP.
 *  - Headers without a "from" clause (Gmail's internal "Received: by 2002:...")
 *    record no peer and are skipped.
 *  - A "from" clause with a private address is an internal relay inside the
 *    receiving organization; reading continues.
 *  - The peer address is taken from the receiver's TCP-info comment
 *    "(... [IP])", never from the HELO name, which the sender chooses.
 *  - If the receiver did not record a peer address, the IP is not established
 *    (no guessing further down).
 *  - If the receiver's own Received-SPF or Authentication-Results header names
 *    a different client IP, the context is in conflict and not used.
 * Anything not established reliably returns trusted: false, and SPF is then
 * reported as UNKNOWN. Assumes the topmost headers come from the receiving
 * server (true for Gmail; an uploaded file is only as trustworthy as its source).
 */
export const RECEIVED_SCAN_LIMIT = 25;

export type SmtpContextGap =
  | "NO_RECEIVED_HEADERS"
  | "NO_CONNECTING_IP"
  | "NO_PUBLIC_CONNECTING_IP"
  | "SMTP_CONTEXT_CONFLICT";

export type SmtpContext =
  | {
      trusted: true;
      ip: string;
      helo: string | null;
      hopIndex: number;
      receivedBy: string | null;
      /** The receiver's own SPF header names the same client IP. */
      corroborated: boolean;
    }
  | { trusted: false; reason: SmtpContextGap };

export function ipToken(token: string) {
  const bare = token
    .replace(/^\[|\]$/g, "")
    .replace(/^ipv6:/i, "")
    .replace(/\.$/, "");
  const version = isIP(bare);
  return version === 6 ? bare.toLowerCase() : version === 4 ? bare : null;
}

/** The peer address the receiver recorded: the last IP in its TCP-info comments, else the last bracketed IP. */
function peerAddress(clause: string) {
  const fromComments = [...clause.matchAll(/\(([^()]*)\)/g)].flatMap((match) =>
    match[1]
      .split(/[\s,;=]+/)
      .map(ipToken)
      .filter((ip): ip is string => Boolean(ip)),
  );
  if (fromComments.length) return fromComments[fromComments.length - 1];
  const bracketed = [...clause.matchAll(/\[([^\]\s]+)\]/g)]
    .map((match) => ipToken(match[1]))
    .filter((ip): ip is string => Boolean(ip));
  return bracketed.length ? bracketed[bracketed.length - 1] : null;
}

/** Client IP the receiving server itself recorded in its SPF headers, if any. */
function receiverRecordedClientIp(captured: unknown) {
  const spf = headerValues(captured, "received-spf")[0];
  const fromSpf = spf?.match(/client-ip\s*=\s*([0-9a-fA-F:.]+)/)?.[1];
  if (fromSpf && ipToken(fromSpf)) return ipToken(fromSpf);
  const results = headerValues(captured, "authentication-results")[0];
  const fromResults = results?.match(/sender IP is\s+([0-9a-fA-F:.]+)/i)?.[1];
  return fromResults ? ipToken(fromResults) : null;
}

export function smtpContext(captured: unknown): SmtpContext {
  const values = headerValues(captured, "received");
  if (!values.length) return { trusted: false, reason: "NO_RECEIVED_HEADERS" };
  for (const [index, value] of values.slice(0, RECEIVED_SCAN_LIMIT).entries()) {
    const flat = value.replace(/\s+/g, " ").trim();
    const clause = flat.match(/^from\s+(.*?)(?=\sby\s|;|$)/i)?.[1];
    if (!clause) continue;
    const ip = peerAddress(clause);
    if (!ip) return { trusted: false, reason: "NO_CONNECTING_IP" };
    if (!isPublicIp(ip)) continue;
    const recorded = receiverRecordedClientIp(captured);
    if (recorded && recorded !== ip)
      return { trusted: false, reason: "SMTP_CONTEXT_CONFLICT" };
    const helo = clause.match(/^([^\s;()[\]]+)/)?.[1]?.replace(/\.$/, "");
    return {
      trusted: true,
      ip,
      helo: helo && !ipToken(helo) ? helo : null,
      hopIndex: index,
      receivedBy:
        flat.match(/\sby\s+([^\s;()]+)/i)?.[1]?.replace(/\.$/, "") ?? null,
      corroborated: recorded === ip,
    };
  }
  return { trusted: false, reason: "NO_PUBLIC_CONNECTING_IP" };
}
