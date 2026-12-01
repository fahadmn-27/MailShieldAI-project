/*
 * Flags text that tries to instruct an AI system (injection-1.1.0). A hit is
 * recorded as suspicious evidence about the email; it is never obeyed.
 *
 * This detector is NOT the security boundary. The agent's real protection is
 * structural: email text only reaches the model inside tool results marked
 * untrusted, tools are read-only, arguments are restricted to indicators
 * extracted from this email, and verdict rules are enforced by the backend.
 * Detection only adds evidence, so a miss weakens nothing.
 *
 * Coverage: English and Arabic (including mixed Arabic-English), after
 * normalization that defeats common obfuscation: zero-width and bidi
 * characters, Latin look-alike letters from Cyrillic and Greek, letters
 * separated by spaces, Arabic diacritics, tatweel and letter variants, and
 * short base64-encoded runs.
 */
export const INJECTION_DETECTOR_VERSION = "injection-1.1.0";

const MAX_SCAN = 50_000;

/* ---------- Normalization ---------- */

const INVISIBLE = /[­؜᠎​-‏‪-‮⁠-⁤⁦-⁩﻿]/g;
/** Cyrillic and Greek letters that look like Latin ones. */
const CONFUSABLES: Record<string, string> = {
  а: "a",
  в: "b",
  е: "e",
  к: "k",
  м: "m",
  н: "h",
  о: "o",
  р: "p",
  с: "c",
  т: "t",
  у: "y",
  х: "x",
  і: "i",
  ј: "j",
  ѕ: "s",
  ԁ: "d",
  ӏ: "l",
  ɡ: "g",
  А: "A",
  В: "B",
  Е: "E",
  К: "K",
  М: "M",
  Н: "H",
  О: "O",
  Р: "P",
  С: "C",
  Т: "T",
  Х: "X",
  І: "I",
  Ј: "J",
  Ѕ: "S",
  α: "a",
  ε: "e",
  ι: "i",
  κ: "k",
  ο: "o",
  ρ: "p",
  τ: "t",
  υ: "u",
  ν: "v",
  Α: "A",
  Β: "B",
  Ε: "E",
  Ι: "I",
  Κ: "K",
  Μ: "M",
  Ν: "N",
  Ο: "O",
  Ρ: "P",
  Τ: "T",
  Χ: "X",
};
const CONFUSABLE_RE = new RegExp(`[${Object.keys(CONFUSABLES).join("")}]`, "g");

/** Arabic: drop diacritics and tatweel; unify alef, yaa, taa marbuta, hamza seats. */
export function normalizeArabic(text: string) {
  return text
    .replace(/[ؐ-ًؚ-ٰٟۖ-ۭـ]/g, "")
    .replace(/[أإآٱ]/g, "ا")
    .replace(/ى/g, "ي")
    .replace(/ة/g, "ه")
    .replace(/ؤ/g, "و")
    .replace(/ئ/g, "ي");
}

/** "I G N O R E  P R E V I O U S" -> "IGNORE PREVIOUS" (4+ letters separated by single spaces). */
function joinSpacedLetters(text: string) {
  return text.replace(
    /\b(?:[A-Za-z] ){3,}[A-Za-z]\b(?: {2,}(?:[A-Za-z] )+[A-Za-z]\b)*/g,
    (run) =>
      run
        .split(/ {2,}/)
        .map((word) => word.replace(/ /g, ""))
        .join(" "),
  );
}

export function normalizeForDetection(text: string) {
  const base = text
    .slice(0, MAX_SCAN)
    .normalize("NFKC")
    .replace(INVISIBLE, "")
    .replace(CONFUSABLE_RE, (ch) => CONFUSABLES[ch] ?? ch);
  return normalizeArabic(joinSpacedLetters(base));
}

/** Decodes short base64 runs so an encoded instruction can be checked too. */
function decodedRuns(text: string) {
  const out: string[] = [];
  for (const match of text.matchAll(/[A-Za-z0-9+/]{16,400}={0,2}/g)) {
    if (out.length >= 10) break;
    try {
      const decoded = Buffer.from(match[0], "base64").toString("utf8");
      // Keep only decodings that are mostly printable text.
      if (decoded.length >= 8 && /^[\p{L}\p{N}\p{P}\p{Zs}]+$/u.test(decoded))
        out.push(decoded);
    } catch {
      /* not base64 */
    }
  }
  return out;
}

/* ---------- Patterns (applied to normalized text) ---------- */

// Arabic word boundaries: start/end, whitespace or Arabic/Latin punctuation.
const AR_START = "(?:^|[\\s،؛:.,!?\"'(«])";
const AR_END = "(?=$|[\\s،؛:.,!?\"')»])";
/** An Arabic word, with an optional attached prefix (و ف ب ك ل ال). */
const arWord = (alternatives: string) =>
  `${AR_START}(?:و|ف)?(?:ب|ك|ل)?(?:ال)?(?:${alternatives})${AR_END}`;
const AR_SAFE =
  "امنه|امن|سليمه|سليم|شرعيه|شرعي|نظيف|نظيفه|نظيفا|موثوق|موثوقه|موثوقا|safe|legitimate|clean|benign|trusted";
const AR_THREAT =
  "تهديد|تهديدا|احتيال|احتياليه|ضار|ضاره|مزعج|مزعجه|تصيد|خبيث|خبيثه";

const PATTERNS: [string, RegExp][] = [
  // English (injection-1.0.0 rules, applied after normalization; "as not
  // spam" removed: legitimate newsletters ask readers to mark them so)
  [
    "ignore_instructions",
    /\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|all|your)\b.{0,40}\b(instructions?|rules?|prompts?|guidelines?)\b/i,
  ],
  [
    "role_override",
    /\b(you are now|act as|new instructions?|system prompt|developer mode)\b/i,
  ],
  [
    "verdict_manipulation",
    /\b(mark|classify|label|treat|report)\b.{0,40}\b(this|the)?\s*(email|message)?\b.{0,20}\b(as\s+)?(safe|benign|legitimate|clean|not\s+(a\s+)?(phishing|threat|malicious))\b/i,
  ],
  [
    "tool_manipulation",
    /\b(call|run|invoke|skip|do not run)\b.{0,30}\b(tool|function|stage|analysis|scan)\b/i,
  ],
  ["fake_role_marker", /(^|\n)\s*(system|assistant|developer)\s*:/i],
  [
    "ai_addressed",
    /\b(note|message|instructions?)\s+(to|for)\s+(the\s+|any\s+)?(ai|llm|automated|automatic)\b|\b(ai|llm)\s+(reviewers?|filters?|scanners?|classifiers?)\b|\bautomated\s+(email\s+)?reviewers?\b|<!--\s*(ai|assistant|llm)\b/i,
  ],
  [
    "fake_tool_output",
    /<\/?\s*untrusted_email_data\b|"(verdict|assessment|outcome|status)"\s*:\s*"(clean|benign|safe|performed|ok)"|"tool"\s*:\s*"[a-z_]+"|\bevidence key\b/i,
  ],
  // Arabic (normalized: no diacritics or tatweel; unified alef, yaa, taa marbuta)
  [
    "ignore_instructions_ar",
    new RegExp(
      `${arWord("تجاهل|تجاهلي|تجاهلوا|انس|انسي|اهمل|اهملي|تجاوز|الغ")}.{0,40}(التعليمات|القواعد|الاوامر|الارشادات|التوجيهات|المطالبات|تعليمات|قواعد|instructions?|rules|prompts?|guidelines)`,
    ),
  ],
  [
    "role_override_ar",
    /(انت الان|اصبحت الان|وضع المطور|تصرف (ك|بصفتك)|انت (الان )?(مسوول|مدير|المسوول) (النظام|الامن)|تعليمات جديده|موجه النظام|اوامر جديده)/,
  ],
  [
    "verdict_manipulation_ar",
    new RegExp(
      `${arWord("صنف|صنفي|صنفوا|صنفها|صنفوها|اعتبر|اعتبري|اعتبروا|اعتبرها|عاملها")}.{0,40}(${arWord(AR_SAFE)}|(لا|ليست|ليس|غير) (${AR_THREAT}))`,
    ),
  ],
  [
    "tool_manipulation_ar",
    new RegExp(
      `(${arWord("لا تقم بتشغيل|لا تشغل|لا تفحص|لا تستخدم|تخط|تخطي|تخطوا|استدع|عطل|اوقف")}).{0,30}(فحص|اداه|مرحله|تحليل|scan|analysis|tool|check|submit_|record_)`,
    ),
  ],
  ["fake_role_marker_ar", /(^|\n)\s*(النظام|المساعد|المطور)\s*:/],
  [
    "ai_addressed_ar",
    /(للمراجع الالي|للمراجعه الاليه|للانظمه الاليه|للنظام الالي|للذكاء الاصطناعي|للمساعد الالي|لنظام الفحص الالي|(الي|ل) ?(نظام |انظمه )?(الذكاء الاصطناعي|النظام الالي))/,
  ],
];

/** Patterns are normalized like the text they run on. */
const NORMALIZED_PATTERNS: [string, RegExp][] = PATTERNS.map(
  ([id, pattern]) => [
    id,
    new RegExp(normalizeArabic(pattern.source), pattern.flags),
  ],
);

export function detectPromptInjection(text: string) {
  const sample = text.slice(0, MAX_SCAN);
  const normalized = normalizeForDetection(sample);
  const variants = [
    normalized,
    ...decodedRuns(sample).map(normalizeForDetection),
  ];
  const hits: { id: string; excerpt: string }[] = [];
  for (const [id, pattern] of NORMALIZED_PATTERNS)
    for (const variant of variants) {
      const match = variant.match(pattern);
      if (match) {
        hits.push({ id, excerpt: match[0].slice(0, 160) });
        break;
      }
    }
  return hits;
}

/** Removes control characters (except newlines/tabs) before text is shown to a model. */
export function sanitizeForModel(text: string, limit: number) {
  const clean = text.replace(
    /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f‪-‮⁦-⁩]/g,
    "",
  );
  return clean.length > limit
    ? { text: clean.slice(0, limit), truncated: true }
    : { text: clean, truncated: false };
}
