/*
 * Phase 7b detection signals (checks-1.1.0), shared by Basic Analysis
 * (metadata only: sender, recipients, subject, thread headers) and the
 * Indicator Engine inside an authorized Deep Check (full content).
 *
 * Everything here is deterministic, linear-time, and bounded. Content rules
 * work in English, Arabic, and mixed Arabic-English text after Arabic
 * normalization, and match within one sentence so that unrelated words far
 * apart do not combine. Sentences that give security advice ("we will never
 * ask for your bank details") are ignored by the payment rules.
 */
import { domainToUnicode } from "node:url";
import { headerValues, type CapturedHeaders } from "../headers-core";
import { firstAddress } from "../address";
import { normalizeArabic } from "../playbook/tools/injection";

const MAX_TEXT = 60_000;

/** Patterns are normalized like the text they run on (ى->ي, ة->ه, أ->ا, ...). */
const norm = (pattern: RegExp) =>
  new RegExp(normalizeArabic(pattern.source), pattern.flags);

/* ---------- Domains ---------- */

/** Second-level labels treated as part of the suffix (example: co.uk, gov.sa). */
const SUFFIX_LABELS = new Set(["co", "com", "net", "org", "gov", "edu", "ac"]);

/** Splits a host into its registrable label and its suffix. */
export function registrable(host: string) {
  const labels = host
    .toLowerCase()
    .replace(/\.$/, "")
    .split(".")
    .filter(Boolean);
  if (labels.length < 2) return { label: labels[0] ?? "", suffix: "" };
  let cut = labels.length - 1;
  if (labels.length >= 3 && SUFFIX_LABELS.has(labels[cut - 1])) cut -= 1;
  return { label: labels[cut - 1], suffix: labels.slice(cut).join(".") };
}

const SKELETON: Record<string, string> = {
  а: "a",
  е: "e",
  о: "o",
  р: "p",
  с: "c",
  у: "y",
  х: "x",
  і: "i",
  ј: "j",
  ѕ: "s",
  ԁ: "d",
  ӏ: "l",
  ɡ: "g",
  α: "a",
  ο: "o",
  ρ: "p",
  ν: "v",
  ι: "i",
  "0": "o",
  "1": "l",
  "3": "e",
  "5": "s",
  "@": "a",
  $: "s",
};
/** Visual skeleton: Unicode look-alikes and common digit swaps folded to Latin. */
export function skeleton(label: string) {
  let text = label;
  if (/xn--/i.test(text)) {
    try {
      text = domainToUnicode(text) || text;
    } catch {
      /* keep */
    }
  }
  return [...text.toLowerCase().normalize("NFKC")]
    .map((ch) => SKELETON[ch] ?? ch)
    .join("")
    .replace(/rn/g, "m")
    .replace(/vv/g, "w");
}

/** Damerau-Levenshtein distance with an early exit above `max`. */
export function editDistance(a: string, b: string, max = 2) {
  if (Math.abs(a.length - b.length) > max) return max + 1;
  if (a.length > 64 || b.length > 64) return a === b ? 0 : max + 1;
  const rows: number[][] = [];
  for (let i = 0; i <= a.length; i++) {
    rows.push([i]);
    for (let j = 1; j <= b.length; j++) {
      if (i === 0) {
        rows[0][j] = j;
        continue;
      }
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let value = Math.min(
        rows[i - 1][j] + 1,
        rows[i][j - 1] + 1,
        rows[i - 1][j - 1] + cost,
      );
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1])
        value = Math.min(value, rows[i - 2][j - 2] + 1);
      rows[i][j] = value;
    }
    if (Math.min(...rows[i]) > max) return max + 1;
  }
  return rows[a.length][b.length];
}

const COMBO_WORDS =
  /^(secure|security|verify|verification|login|signin|portal|account|accounts|billing|pay|payment|payments|hr|support|help|update|service|services|mail|webmail|online|auth|sso|id|my|finance|invoice|invoices|team|group|app)$/;

/**
 * Whether `host` imitates `reference` without belonging to it: same label on
 * another suffix, a homograph or digit swap, a one- or two-letter typo, or
 * the reference label combined with a service word ("portal-acme").
 */
export function imitates(host: string, reference: string) {
  const h = host.toLowerCase().replace(/\.$/, "");
  const r = reference.toLowerCase().replace(/\.$/, "");
  if (!h || !r || h === r || h.endsWith(`.${r}`) || r.endsWith(`.${h}`))
    return null;
  const a = registrable(h);
  const b = registrable(r);
  if (!a.label || !b.label || b.label.length < 5) return null;
  if (a.label === b.label)
    return a.suffix !== b.suffix ? "same name, different domain ending" : null;
  const sa = skeleton(a.label);
  const sb = skeleton(b.label);
  if (sa === sb) return "look-alike characters";
  if (b.label.length >= 6 && editDistance(sa, sb, 2) <= 2)
    return "spelling variant";
  const parts = a.label.split("-");
  if (
    parts.length > 1 &&
    parts.includes(b.label) &&
    parts
      .filter((part) => part !== b.label)
      .every((part) => COMBO_WORDS.test(part))
  )
    return "name combined with a service word";
  if (
    a.label.startsWith(b.label) &&
    COMBO_WORDS.test(a.label.slice(b.label.length))
  )
    return "name combined with a service word";
  return null;
}

/**
 * Whether a sender host imitates the brand in its display name. Stricter
 * than imitates(): only homographs, digit swaps, and one-letter typos count,
 * hyphens are ignored, and a domain that contains the brand is the brand's own.
 */
export function imitatesBrand(host: string, brands: string[]) {
  if (!brands.length) return null;
  const labels = host
    .toLowerCase()
    .split(".")
    .slice(0, -1)
    .map((label) => label.replace(/-/g, ""));
  const squashed = labels.map((label) => skeleton(label));
  // The brand joined to a security word ("acmebank-verify") imitates it.
  const parts = registrable(host).label.split("-");
  for (const brand of brands)
    if (
      parts.length > 1 &&
      parts.some((part) => part === brand) &&
      parts.every((part) => part === brand || SECURITY_WORDS.test(part))
    )
      return { brand, why: "brand combined with a security word" };
  const own = registrable(host).label.replace(/-/g, "");
  const ownSkeleton = skeleton(own);
  // Exact brand: its own domain.
  if (brands.includes(own)) return null;
  for (const brand of brands) {
    if (ownSkeleton === brand && own !== brand)
      return { brand, why: "look-alike characters" };
    if (
      brand.length >= 7 &&
      !/\d/.test(own) &&
      editDistance(ownSkeleton, brand, 1) === 1
    )
      return { brand, why: "spelling variant" };
  }
  // A domain that contains the brand (or the reverse) is the brand's own.
  for (const brand of brands)
    if (labels.some((label) => label.includes(brand) || brand.includes(label)))
      return null;
  for (const brand of brands)
    if (squashed.includes(brand) && !labels.includes(brand))
      return { brand, why: "look-alike characters" };
  return null;
}

const SECURITY_WORDS =
  /^(secure|security|verify|verification|verified|login|signin|logon|auth|authentication|account|accounts|update|alert|alerts|support|helpdesk|protect|protection|confirm|safety|unlock|recovery)$/;

/**
 * A punycode (internationalized) label that mixes Latin letters with
 * Cyrillic or Greek look-alikes: a homograph whatever the display name says.
 */
export function mixedScriptLabel(host: string) {
  for (const label of host.toLowerCase().split(".")) {
    if (!label.startsWith("xn--")) continue;
    let unicode = label;
    try {
      unicode = domainToUnicode(label) || label;
    } catch {
      continue;
    }
    if (/[a-z]/.test(unicode) && /[\u0370-\u03ff\u0400-\u04ff]/.test(unicode))
      return unicode;
  }
  return null;
}

const GENERIC_NAME_WORDS =
  /^(the|team|support|service|services|desk|help|helpdesk|it|security|billing|accounts?|receivable|payable|customer|care|notifications?|alerts?|no|reply|noreply|admin|info|via|from|department|dept|group|inc|ltd|llc|official|online|mail|center|centre|sso|sign|on|single|co|company|corp|corporation|plc|gmbh|llp)$/i;

/** Brand-like names in a display name ("Relecloud Bank Security" -> relecloudbank, relecloud). */
export function displayBrands(display: string | null) {
  if (!display) return [];
  const words = display
    .normalize("NFKC")
    .replace(/[^\p{L}\p{N}\s'-]/gu, " ")
    .split(/\s+/)
    .map((word) => word.replace(/'/g, "").toLowerCase())
    .filter((word) => /^[a-z0-9]+$/.test(word));
  const kept: string[] = [];
  for (const word of words) {
    if (GENERIC_NAME_WORDS.test(word)) break;
    kept.push(word);
  }
  const out = new Set<string>();
  for (let n = 1; n <= Math.min(4, kept.length); n++)
    out.add(kept.slice(0, n).join(""));
  return [...out].filter((brand) => brand.length >= 6);
}

/* ---------- Headers ---------- */

export function recipientDomains(
  rawHeaders: CapturedHeaders | null | undefined,
) {
  if (!rawHeaders) return [];
  const out = new Set<string>();
  for (const name of ["To", "Cc", "Delivered-To"])
    for (const value of headerValues(rawHeaders, name))
      for (const part of value.slice(0, 4000).split(",").slice(0, 50)) {
        const address = firstAddress(part);
        const domain = address?.split("@")[1]?.toLowerCase();
        if (domain) out.add(domain);
      }
  return [...out].slice(0, 20);
}

/**
 * Thread headers are only judged when the capture is known to include them:
 * full captures (EML upload, Deep Check) and metadata captures since Phase
 * 7b both include MIME-Version; older metadata captures do not.
 */
export function threadHeaders(rawHeaders: CapturedHeaders | null | undefined) {
  if (!rawHeaders || !headerValues(rawHeaders, "MIME-Version").length)
    return null;
  return {
    inReplyTo: headerValues(rawHeaders, "In-Reply-To").length > 0,
    references: headerValues(rawHeaders, "References").length > 0,
  };
}

export const REPLY_SUBJECT = /^\s*(re|aw|sv|antw|رد|الرد)\s*[:：]/i;

/* ---------- Content (English, Arabic, mixed) ---------- */

export function prepareText(text: string) {
  return normalizeArabic(
    text
      .slice(0, MAX_TEXT)
      .normalize("NFKC")
      .replace(/[​-‏⁠﻿]/g, ""),
  ).toLowerCase();
}

/** Sentences (and lines), so that rules only combine words that belong together. */
export function sentences(text: string) {
  return text
    .split(/(?<=[.!?؟。])\s+|\n+|[؛;]/)
    .map((item) => item.trim())
    .filter(Boolean)
    .slice(0, 2000);
}

/** Security advice, not a request ("we will never ask for your bank details"). */
const ADVICE = norm(
  /\b(never|will not|won't|do not|don't) (ask|request|contact)|only (be made|change) by you|لن (نطلب|يطلب|تطلب)|لا (نطلب|يطلب) (ابدا|منك)|لن نسالك/,
);

const ACCOUNT_TERMS = norm(
  /\biban\b|\b[a-z]{2}\d{2}(?: ?[a-z0-9]{4}){3,7}\b|\b(bank|banking|beneficiary|remittance|deposit|salary|payroll) (account|details|information|info|instructions)\b|\baccount (number|details)\b|\b(new|secondary|different|updated) account\b|الايبان|ايبان|\biban\b|رقم الحساب|الحساب البنكي|حساب بنكي|حسابنا|حسابي|الحساب الجديد|حساب جديد|الحساب الثانوي|حسابنا الثانوي|بيانات الحساب|بيانات التحويل|البيانات البنكيه|بيانات بنكيه|bank details|vendor records|payroll account/,
);
const CHANGE_TERMS = norm(
  /\b(new|updated?|changed?|change of|changing|moved|switch(ed)?|no longer|secondary|different|replace|instead|redirect)\b|جديد|الجديد|تغيير|تغير|تحديث|حدث|نقل|نقلت|الثانوي|الثاني|الاخر|اخر|بديل|البديل|لم يعد|بدلا|غيرت|غيّرت|\b(other|alternate|alternative|under review)\b/,
);
const PAYMENT_TERMS = norm(
  /\b(pay|paid|payments?|invoices?|transfer|remit|remittance|wire|deposit|salary|payroll|outstanding|due)\b|فاتور|الفواتير|دفع|سداد|تحويل|المدفوعات|مستحق|حواله|راتب|الراتب|رواتب|ايداع|payments/,
);

const PAYROLL_TERMS = norm(
  /\b(salary|payroll|direct deposit|paycheck|pay ?check|wages?)\b|راتب|الراتب|رواتب|مسير|ايداع الراتب/,
);

const MONEY_ACTION = norm(
  /\b(wire|transfer|payment|pay|process|arrange|deposit|gift ?cards?|codes?|funds?)\b|حواله|تحويل|دفعه|سداد|مبلغ|بطاقات|قسائم|اكواد|الاكواد|gift cards?/,
);
const PRESSURE = norm(
  /\b(urgent|urgently|asap|immediately|today|this morning|before \d|end of day|confidential|discreet|keep (this|it) (between us|quiet|to yourself)|between us|do not discuss|don't discuss|(i'?m|i am) (in|at) (a )?(meeting|conference)|can'?t (talk|take calls|answer)|reply only|email only)\b|عاجل|اليوم|قبل الساعه|قبل نهايه الدوام|سري|سريه|بسريه|بيننا|لا تخبر|في اجتماع|في meeting|لا استطيع الرد|ما اقدر ارد|confidential/,
);
const REQUEST = norm(
  /\b(i need|please (process|arrange|send|make|buy|handle)|can you|could you|kindly|buy|send me)\b|احتاج|ابغى|ابغاك|اريد|يرجى|ارجو|اشتر|ارسل لي|ممكن/,
);

const GIFT_CARDS = norm(
  /\bgift ?cards?\b|بطاقات (هدايا|شراء|الهدايا)|بطاقات هديه|قسائم|gift cards?/,
);
const CODES = norm(
  /\b(codes?|scratch|photos?|pictures?|pins?)\b|الاكواد|اكواد|الارقام السريه|الرمز|صور|امسح/,
);

const URGENCY_AR = norm(
  /خلال \d+ (ساعه|ساعات)|خلال (يوم واحد|ساعه)|سيتم (ايقاف|تعليق|تعطيل|اغلاق|حذف|رفض)|لتجنب (الايقاف|الاغلاق|الاجراءات|تعليق)|تجنب (الايقاف|الاغلاق)|ايقاف (حسابك|بطاقتك)|تحقق من هويتك|تاكيد هويتك|اكد هويتك|بيانات بطاقتك|رمز التحقق|كلمه المرور ورمز|ادخل (كلمه المرور|الرمز)|اعاده التحقق|اجراء مطلوب|تحديث البيانات|بشكل عاجل|اشعار نهائي|انذار نهائي/,
);
const URGENCY_EN_EXTRA = norm(
  /\b(within \d+ hours?|will be (suspended|deactivated|deleted|rejected|returned)|to avoid (suspension|legal action|deactivation)|final notice|re-?verif(y|ied|ication)|confirm (it'?s you|your identity)|sign in again|session (has )?expired)\b/,
);

const CARD_TERMS = norm(
  /\b(card (number|details|information|data)|cvv|cvc|security code|expiry date|expiration date)\b|بيانات (بطاقتك|البطاقه)|رقم البطاقه|رقم بطاقتك|الرقم السري للبطاقه|تاريخ الانتهاء|رمز cvv/,
);
const CARD_ACTIONS = norm(
  /\b(verify|confirm|update|enter|provide|re-?enter|validate|submit)\b|تاكيد|اكد|تحديث|حدث|ادخل|ارسل|تحقق|زودنا/,
);

export type ContentSignal = { checkId: string; value: string };

export function contentSignals(subject: string, body: string): ContentSignal[] {
  const text = prepareText(`${subject}\n${body}`);
  const list = sentences(text);
  const signals: ContentSignal[] = [];
  const first = (test: (s: string) => boolean) => list.find(test);

  const redirect = first(
    (s) =>
      !ADVICE.test(s) &&
      ACCOUNT_TERMS.test(s) &&
      CHANGE_TERMS.test(s) &&
      (PAYMENT_TERMS.test(s) ||
        /\biban\b|ايبان|\b[a-z]{2}\d{2}(?: ?[a-z0-9]{4}){3,}/.test(s)),
  );
  if (redirect)
    signals.push({
      checkId: PAYROLL_TERMS.test(redirect)
        ? "content.payroll_diversion"
        : "content.payment_redirection",
      value: redirect.slice(0, 200),
    });
  else {
    const payroll = first(
      (s) =>
        !ADVICE.test(s) &&
        PAYROLL_TERMS.test(s) &&
        CHANGE_TERMS.test(s) &&
        /\b(account|bank|deposit|iban)\b|حساب|الحساب|البنك|ايبان/.test(s),
    );
    if (payroll)
      signals.push({
        checkId: "content.payroll_diversion",
        value: payroll.slice(0, 200),
      });
  }

  const gift = first((s) => GIFT_CARDS.test(s));
  if (gift && (CODES.test(text) || REQUEST.test(gift)))
    signals.push({
      checkId: "content.gift_card_request",
      value: gift.slice(0, 200),
    });

  // Executive-style money request under pressure (business email compromise).
  const pressured = list.some((s) => PRESSURE.test(s));
  const moneyAsk = first((s) => MONEY_ACTION.test(s) && REQUEST.test(s));
  if (pressured && moneyAsk && !gift)
    signals.push({
      checkId: "content.bec_request",
      value: moneyAsk.slice(0, 200),
    });

  const card = first(
    (s) => !ADVICE.test(s) && CARD_TERMS.test(s) && CARD_ACTIONS.test(s),
  );
  if (card)
    signals.push({
      checkId: "content.card_data_request",
      value: card.slice(0, 200),
    });

  const urgent = first(
    (s) => !ADVICE.test(s) && (URGENCY_AR.test(s) || URGENCY_EN_EXTRA.test(s)),
  );
  const urgency = urgent?.match(URGENCY_AR) ?? urgent?.match(URGENCY_EN_EXTRA);
  if (urgency)
    signals.push({
      checkId: "content.urgency_or_credentials",
      value: urgency[0],
    });

  if (
    /\b(password|passcode|pwd|pin)\s*(:|=|is)\s*\S{3,}|كلمه المرور\s*(:|：|هي)\s*\S{3,}|(الرمز|الرقم السري)\s*[:：]\s*\S{3,}/.test(
      text,
    )
  )
    signals.push({
      checkId: "content.password_in_message",
      value: "password given in the message",
    });
  return signals;
}

/* ---------- Links ---------- */

const DOWNLOAD_EXT =
  /\.(zip|rar|7z|tar|gz|iso|img|vhdx?|exe|scr|msi|js|vbs|hta|bat|cmd|lnk|jar|apk|dmg)$/i;

export function downloadLink(url: string) {
  try {
    const parsed = new URL(url);
    return DOWNLOAD_EXT.test(parsed.pathname) ? parsed.hostname : null;
  } catch {
    return null;
  }
}

/**
 * OAuth consent phishing: an authorize link that asks for mailbox or
 * offline access and sends the grant to a host outside the authorizing
 * provider.
 */
export function oauthConsentLink(url: string) {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return null;
  }
  if (
    !/\/(oauth2?|o\/oauth2|connect)\/.*authori[sz]e|\/authori[sz]e\b/i.test(
      parsed.pathname,
    )
  )
    return null;
  const params = parsed.searchParams;
  if (!params.get("client_id")) return null;
  const scope = (params.get("scope") ?? "").toLowerCase();
  const broad =
    /mail|offline_access|\.default|gmail|files\.|drive|contacts|user\.readwrite|full_access/.test(
      scope,
    );
  let redirectHost: string | null = null;
  try {
    redirectHost = new URL(
      params.get("redirect_uri") ?? "",
    ).hostname.toLowerCase();
  } catch {
    redirectHost = null;
  }
  const authHost = registrable(parsed.hostname);
  const foreign =
    redirectHost !== null &&
    (registrable(redirectHost).label !== authHost.label ||
      registrable(redirectHost).suffix !== authHost.suffix);
  return broad && foreign ? `${parsed.hostname} -> ${redirectHost}` : null;
}
