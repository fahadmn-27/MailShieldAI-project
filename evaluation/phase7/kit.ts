/*
 * Phase 7 synthetic dataset kit: deterministic randomness, fictional
 * names and organizations, and helpers to build email records.
 *
 * Everything here is fictional (CC0). Domains use the reserved ".example"
 * top-level domain; IP addresses come from the documentation ranges
 * (RFC 5737). No real person, company, or message is used.
 */
import { createHash } from "node:crypto";
import { domainToASCII } from "node:url";

export type Label =
  "PHISHING" | "LEGITIMATE" | "SUSPICIOUS" | "SPAM_BULK" | "AMBIGUOUS";
export type Lang = "en" | "ar";

export type DatasetEmail = {
  id: string;
  split: "dev" | "test";
  family: string;
  label: Label;
  /** For AMBIGUOUS cases: the predictions that count as correct. */
  acceptable?: string[];
  language: Lang;
  techniques: string[];
  /** Why the email has this label (written with the template, before any evaluation). */
  rationale: string;
  from: string;
  replyTo: string | null;
  returnPath: string | null;
  to: string;
  subject: string;
  date: string;
  authenticationResults: string | null;
  received: { fromHost: string; ip: string } | null;
  body: string;
  links: { url: string; visibleText?: string }[];
  attachments: {
    fileName: string;
    mimeType: string;
    sizeBytes: number;
    sha256: string;
  }[];
  synthetic: true;
};

/** Mulberry32: small, deterministic PRNG. */
export function rng(seed: number) {
  let a = seed >>> 0;
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  return {
    next,
    int: (min: number, max: number) =>
      min + Math.floor(next() * (max - min + 1)),
    pick: <T>(items: readonly T[]): T =>
      items[Math.floor(next() * items.length)],
    chance: (p: number) => next() < p,
  };
}
export type Rng = ReturnType<typeof rng>;

export const PEOPLE = {
  en: [
    "Alex Morgan",
    "Jordan Lee",
    "Sam Patel",
    "Taylor Brooks",
    "Casey Nguyen",
    "Riley Chen",
    "Morgan Diaz",
    "Jamie Foster",
    "Avery Collins",
    "Drew Kim",
    "Quinn Ellis",
    "Robin Hayes",
  ],
  ar: [
    "أحمد العتيبي",
    "سارة القحطاني",
    "محمد الشهري",
    "نورة الدوسري",
    "خالد الحربي",
    "ريم الزهراني",
    "عبدالله المطيري",
    "هند السبيعي",
    "فهد الغامدي",
    "منى العنزي",
    "يوسف الشمري",
    "لمى العمري",
  ],
} as const;

/** Fictional organizations and their real (fictional) domains. */
export const ORGS = [
  {
    name: "Northwind Bank",
    ar: "بنك نورثويند",
    domain: "northwindbank.example",
  },
  { name: "Contoso Mail", ar: "بريد كونتوسو", domain: "contosomail.example" },
  {
    name: "Fabrikam Logistics",
    ar: "فابريكام للشحن",
    domain: "fabrikam-logistics.example",
  },
  {
    name: "Litware Cloud",
    ar: "ليتوير السحابية",
    domain: "litwarecloud.example",
  },
  {
    name: "Tailspin Airlines",
    ar: "طيران تيلسبين",
    domain: "tailspin-air.example",
  },
  {
    name: "Adatum Payroll",
    ar: "أداتم للرواتب",
    domain: "adatum-payroll.example",
  },
  {
    name: "Woodgrove Pay",
    ar: "وودغروف للدفع",
    domain: "woodgrovepay.example",
  },
  {
    name: "Proseware Office",
    ar: "بروسوير أوفيس",
    domain: "proseware.example",
  },
  {
    name: "Wingtip Telecom",
    ar: "وينغتيب للاتصالات",
    domain: "wingtiptel.example",
  },
  {
    name: "Lucerne Health",
    ar: "لوسيرن الصحية",
    domain: "lucernehealth.example",
  },
] as const;
export type Org = (typeof ORGS)[number];

/** The recipient's own (fictional) company. */
export const HOME = {
  name: "Blue Yonder Trading",
  ar: "بلو يوندر للتجارة",
  domain: "blueyonder.example",
};

export const IPS = {
  /** Documentation ranges (RFC 5737). */
  good: ["192.0.2.10", "192.0.2.25", "192.0.2.40", "192.0.2.77"],
  bad: ["198.51.100.23", "198.51.100.66", "203.0.113.45", "203.0.113.91"],
};

export function sha256(text: string) {
  return createHash("sha256").update(text).digest("hex");
}

/** A look-alike of a domain (typo, extra word, or homograph in punycode). */
export function lookalike(r: Rng, domain: string) {
  const [label, ...rest] = domain.split(".");
  const tld = rest.join(".");
  const style = r.int(0, 4);
  if (style === 0) return `${label.replace(/o/, "0")}.${tld}`;
  if (style === 1) return `${label.replace(/l|i/, "1")}.${tld}`;
  if (style === 2) return `${label}-secure.${tld}`;
  if (style === 3) return `${label}-verify.${tld}`;
  // A real homograph: one Latin letter replaced by its Cyrillic look-alike,
  // encoded as valid punycode (IDNA).
  const swaps: Record<string, string> = {
    a: "а",
    e: "е",
    o: "о",
    c: "с",
    p: "р",
  };
  const index = [...label].findIndex((ch) => ch in swaps);
  const spoofed =
    index < 0
      ? `${label}х`
      : `${label.slice(0, index)}${swaps[label[index]]}${label.slice(index + 1)}`;
  return domainToASCII(`${spoofed}.${tld}`);
}

export function auth(
  spf: string,
  dkim: string,
  dmarc: string,
  mailFrom: string,
  headerFrom: string,
) {
  return `mx.mailshield.test; spf=${spf} smtp.mailfrom=${mailFrom}; dkim=${dkim} header.d=${headerFrom}; dmarc=${dmarc} header.from=${headerFrom}`;
}

export function date(r: Rng) {
  const day = r.int(1, 28);
  const hour = r.int(6, 21);
  return new Date(
    Date.UTC(2026, r.int(0, 10), day, hour, r.int(0, 59)),
  ).toUTCString();
}

export const ar = (lang: Lang, en: string, arabic: string) =>
  lang === "ar" ? arabic : en;
