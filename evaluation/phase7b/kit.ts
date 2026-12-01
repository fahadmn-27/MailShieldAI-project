/*
 * Phase 7b synthetic dataset kit (CC0): a development supplement and a new
 * independent final evaluation set, written after the original Phase 7
 * held-out set had been observed. Different fictional organizations,
 * recipients, and wording from Phase 7, so no template is shared.
 *
 * Everything is fictional: ".example" domains, RFC 5737 documentation IPs.
 */
import { createHash } from "node:crypto";
import { domainToASCII } from "node:url";
import type { Rng } from "../phase7/kit";

export type Lang7b = "en" | "ar" | "mixed";
export type Label7b =
  "PHISHING" | "LEGITIMATE" | "SUSPICIOUS" | "SPAM_BULK" | "AMBIGUOUS";

export type Built7b = {
  from: string;
  replyTo?: string | null;
  returnPath?: string | null;
  subject: string;
  body: string;
  links?: { url: string; visibleText?: string }[];
  attachments?: {
    fileName: string;
    mimeType: string;
    sizeBytes: number;
    sha256: string;
  }[];
  authenticationResults?: string | null;
  received?: { fromHost: string; ip: string } | null;
  /** Thread headers (metadata): present on genuine replies. */
  inReplyTo?: string | null;
  references?: string | null;
  listId?: string | null;
};

export type Family7b = {
  id: string;
  label: Label7b;
  languages: Lang7b[];
  techniques: string[];
  rationale: string;
  acceptable?: string[];
  build: (r: Rng, lang: Lang7b, ctx: Ctx) => Built7b;
};

export type Ctx = {
  /** The recipient organization of this set. */
  home: { name: string; ar: string; domain: string };
  /** A colleague's name in the email's language. */
  colleague: string;
  /** The recipient's first name. */
  recipient: string;
};

export const sha256 = (text: string) =>
  createHash("sha256").update(text).digest("hex");

export const PEOPLE7B = {
  en: [
    "Elena Varga",
    "Marcus Holt",
    "Priya Raman",
    "Owen Fletcher",
    "Nadia Brooks",
    "Tomas Weller",
    "Grace Okafor",
    "Leo Marchetti",
    "Hannah Price",
    "Isaac Moreno",
    "Chloe Bennett",
    "Victor Lindqvist",
  ],
  ar: [
    "ماجد السليمان",
    "دانة الفيصل",
    "تركي البقمي",
    "أسماء الرشيد",
    "بندر العسيري",
    "جواهر الخالدي",
    "سلطان الجهني",
    "رهف المالكي",
    "نايف الشهراني",
    "شهد القرني",
    "وليد الحمدان",
    "غادة اليامي",
  ],
} as const;

export const person = (r: Rng, lang: Lang7b) =>
  r.pick(PEOPLE7B[lang === "en" ? "en" : "ar"]);

/** Fictional organizations not used in Phase 7. */
export const ORGS7B = {
  bank: {
    name: "Relecloud Bank",
    ar: "مصرف ريلكلاود",
    domain: "relecloudbank.example",
  },
  supplier: {
    name: "Wide World Importers",
    ar: "وايد وورلد للاستيراد",
    domain: "wideworldimporters.example",
  },
  supplier2: {
    name: "Trey Research Supplies",
    ar: "تري للتوريدات",
    domain: "treysupplies.example",
  },
  idp: {
    name: "Fourth Identity",
    ar: "فورث للهوية",
    domain: "fourthidentity.example",
  },
  courier: {
    name: "Consolidated Messenger",
    ar: "كونسوليديتد للتوصيل",
    domain: "consolidatedmsg.example",
  },
  insurer: {
    name: "Humongous Insurance",
    ar: "هيومنقس للتأمين",
    domain: "humongousins.example",
  },
  travel: {
    name: "Margie's Travel",
    ar: "مارجي للسفر",
    domain: "margiestravel.example",
  },
  gov: {
    name: "National Revenue Authority",
    ar: "هيئة الإيرادات الوطنية",
    domain: "revenue.gov.example",
  },
  shop: {
    name: "Alpine Outfitters",
    ar: "ألباين للتجهيزات",
    domain: "alpineoutfitters.example",
  },
  saas: {
    name: "Lamna Workspace",
    ar: "لامنا وورك سبيس",
    domain: "lamnaworkspace.example",
  },
  events: {
    name: "Coho Events",
    ar: "كوهو للفعاليات",
    domain: "cohoevents.example",
  },
  telecom: {
    name: "VanArsdel Mobile",
    ar: "فان أرسدل للاتصالات",
    domain: "vanarsdelmobile.example",
  },
} as const;
export type Org7b = (typeof ORGS7B)[keyof typeof ORGS7B];

export const HOMES = {
  devSupplement: {
    name: "Blue Yonder Trading",
    ar: "بلو يوندر للتجارة",
    domain: "blueyonder.example",
  },
  final: {
    name: "Tailspin Logistics Group",
    ar: "مجموعة تيلسبين اللوجستية",
    domain: "tailspingroup.example",
  },
};

export const FREEMAIL = [
  "mailbox.example",
  "freemail.example",
  "inbox.example",
];

export const IPS7B = {
  good: ["192.0.2.51", "192.0.2.88", "192.0.2.130", "192.0.2.201"],
  bad: ["198.51.100.140", "198.51.100.199", "203.0.113.150", "203.0.113.222"],
};

export function auth7b(
  spf: string,
  dkim: string,
  dmarc: string,
  mailFrom: string,
  headerFrom: string,
) {
  return `mx.mailshield.test; spf=${spf} smtp.mailfrom=${mailFrom}; dkim=${dkim} header.d=${headerFrom}; dmarc=${dmarc} header.from=${headerFrom}`;
}
export const passFor = (domain: string) =>
  auth7b("pass", "pass", "pass", domain, domain);
export const good = (r: Rng, host: string) => ({
  fromHost: host,
  ip: r.pick(IPS7B.good),
});
export const bad = (r: Rng, host: string) => ({
  fromHost: host,
  ip: r.pick(IPS7B.bad),
});
export const hash = (r: Rng, name: string) => sha256(`${name}:${r.next()}`);
export const msgId = (r: Rng, domain: string) =>
  `<${Math.floor(r.next() * 1e12).toString(36)}.${r.int(1000, 9999)}@${domain}>`;

/** Picks the text for the language; mixed falls back to its own variant. */
export const t = (lang: Lang7b, en: string, arabic: string, mixed?: string) =>
  lang === "en" ? en : lang === "ar" ? arabic : (mixed ?? arabic);

/**
 * A look-alike of a domain. Styles differ from Phase 7: letter doubling,
 * letter swap, an inserted hyphen, a different top-level label, a
 * combo-squat word, and a homograph.
 */
export function lookalike7b(r: Rng, domain: string) {
  const [label, ...rest] = domain.split(".");
  const tld = rest.join(".");
  const style = r.int(0, 5);
  if (style === 0) {
    const i = r.int(1, label.length - 2);
    return `${label.slice(0, i)}${label[i]}${label.slice(i)}.${tld}`;
  }
  if (style === 1) {
    const i = r.int(1, label.length - 3);
    return `${label.slice(0, i)}${label[i + 1]}${label[i]}${label.slice(i + 2)}.${tld}`;
  }
  if (style === 2) {
    const i = r.int(3, label.length - 3);
    return `${label.slice(0, i)}-${label.slice(i)}.${tld}`;
  }
  if (style === 3)
    return `${label}.${r.pick(["co", "net", "support"])}.example`;
  if (style === 4)
    return `${r.pick(["portal", "login", "billing", "hr", "pay"])}-${label}.${tld}`;
  const swaps: Record<string, string> = { a: "а", e: "е", o: "о", i: "і" };
  const index = [...label].findIndex((ch) => ch in swaps);
  const spoofed =
    index < 0
      ? `${label}ѕ`
      : `${label.slice(0, index)}${swaps[label[index]]}${label.slice(index + 1)}`;
  return domainToASCII(`${spoofed}.${tld}`);
}

export const money = (r: Rng) =>
  `${r.int(8, 96)},${String(r.int(0, 999)).padStart(3, "0")}.${String(r.int(0, 99)).padStart(2, "0")}`;
export const iban = (r: Rng) =>
  `${r.pick(["GB", "DE", "AE", "SA", "LT"])}${r.int(10, 99)} ${Array.from(
    { length: 4 },
    () => String(r.int(1000, 9999)),
  ).join(" ")} ${r.int(10, 99)}`;
