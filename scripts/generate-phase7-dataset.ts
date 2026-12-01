/*
 * Generates the Phase 7 synthetic labeled dataset (CC0), deterministically.
 *
 *   npx tsx scripts/generate-phase7-dataset.ts
 *
 * - 500 emails: 150 PHISHING, 150 LEGITIMATE, 75 SUSPICIOUS, 75 SPAM_BULK,
 *   50 AMBIGUOUS; English and Arabic.
 * - Development and held-out evaluation sets are split by TEMPLATE FAMILY:
 *   every variant of a family (both languages) is in exactly one set, so a
 *   template seen during development never appears in the held-out set.
 * - Exact duplicates are rejected; cross-set near duplicates are measured
 *   (word 3-gram Jaccard) and must stay below the threshold.
 * - The manifest records counts, families per set, leakage checks, and the
 *   SHA-256 of each file, so any change to the held-out set is detectable.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import {
  PEOPLE,
  date,
  rng,
  sha256,
  type DatasetEmail,
  type Label,
} from "../evaluation/phase7/kit";
import {
  PHISHING,
  SUSPICIOUS,
  type Family,
} from "../evaluation/phase7/families-threat";
import {
  AMBIGUOUS,
  LEGITIMATE,
  SPAM_BULK,
} from "../evaluation/phase7/families-other";
import {
  AMBIGUOUS_EXTRA,
  SPAM_EXTRA,
  SUSPICIOUS_EXTRA,
} from "../evaluation/phase7/families-extra";

const SEED = 20261130;
const GENERATOR_VERSION = "phase7-dataset-1.0.0";
const OUT = "evaluation/datasets/phase7";
const TARGETS: Record<Label, number> = {
  PHISHING: 150,
  LEGITIMATE: 150,
  SUSPICIOUS: 75,
  SPAM_BULK: 75,
  AMBIGUOUS: 50,
};
const FAMILIES: Record<Label, Family[]> = {
  PHISHING,
  LEGITIMATE,
  SUSPICIOUS: [...SUSPICIOUS, ...SUSPICIOUS_EXTRA],
  SPAM_BULK: [...SPAM_BULK, ...SPAM_EXTRA],
  AMBIGUOUS: [...AMBIGUOUS, ...AMBIGUOUS_EXTRA],
};
/** Share of each class's families assigned to the held-out set. */
const TEST_SHARE = 0.3;
const NEAR_DUPLICATE = 0.6;

const r = rng(SEED);
const normalize = (text: string) =>
  text.toLowerCase().replace(/\d+/g, "#").replace(/\s+/g, " ").trim();
const shingles = (text: string) => {
  const words = normalize(text).split(" ");
  const set = new Set<string>();
  for (let i = 0; i + 2 < words.length; i++)
    set.add(`${words[i]} ${words[i + 1]} ${words[i + 2]}`);
  return set;
};
const jaccard = (a: Set<string>, b: Set<string>) => {
  if (!a.size && !b.size) return 1;
  let inter = 0;
  for (const item of a) if (b.has(item)) inter++;
  return inter / (a.size + b.size - inter);
};

const emails: DatasetEmail[] = [];
const seen = new Set<string>();
const familySplit: Record<string, "dev" | "test"> = {};
for (const label of Object.keys(TARGETS) as Label[]) {
  const families = [...FAMILIES[label]];
  // Deterministic shuffle, then the first ~30% of families go to the held-out set.
  for (let i = families.length - 1; i > 0; i--) {
    const j = r.int(0, i);
    [families[i], families[j]] = [families[j], families[i]];
  }
  const testCount = Math.max(2, Math.round(families.length * TEST_SHARE));
  families.forEach(
    (family, index) =>
      (familySplit[family.id] = index < testCount ? "test" : "dev"),
  );
  const base = Math.floor(TARGETS[label] / families.length);
  let remainder = TARGETS[label] - base * families.length;
  for (const family of families) {
    const count = base + (remainder-- > 0 ? 1 : 0);
    for (let n = 0; n < count; n++) {
      const lang = family.languages[n % family.languages.length];
      let built;
      let key = "";
      let recipient = "";
      for (let attempt = 0; attempt < 50; attempt++) {
        built = family.build(r, lang, r.pick(PEOPLE[lang]));
        // Real mail is addressed to someone: a recipient and a greeting
        // style vary per email (sometimes no greeting at all).
        recipient = r.pick(PEOPLE[lang]);
        const first = recipient.split(" ")[0];
        const greeting =
          lang === "ar"
            ? r.pick([
                `مرحباً ${first}،`,
                `عزيزي ${first}،`,
                `السلام عليكم ${first}،`,
                `الأستاذ/ة ${first}،`,
                "",
              ])
            : r.pick([
                `Hi ${first},`,
                `Dear ${first},`,
                `Hello ${first},`,
                `${first},`,
                "",
              ]);
        built = {
          ...built,
          body: greeting ? `${greeting}\n\n${built.body}` : built.body,
        };
        // Exact duplicates (same sender, subject, body, links) are rejected.
        key = sha256(
          `${built.from}\n${built.subject}\n${built.body}\n${(built.links ?? []).map((link) => link.url).join(" ")}`
            .toLowerCase()
            .replace(/\s+/g, " "),
        );
        if (!seen.has(key)) break;
        built = undefined;
      }
      if (!built)
        throw new Error(`Could not make a unique variant of ${family.id}`);
      seen.add(key);
      emails.push({
        id: "",
        split: familySplit[family.id],
        family: family.id,
        label,
        ...(family.acceptable ? { acceptable: family.acceptable } : {}),
        language: lang,
        techniques: family.techniques,
        rationale: family.rationale,
        from: built.from,
        replyTo: built.replyTo ?? null,
        returnPath: built.returnPath ?? null,
        to: `${
          recipient
            .split(" ")[0]
            .toLowerCase()
            .replace(/[^a-z]/g, "") || r.pick(["employee", "staff"])
        }${r.int(1, 99)}@blueyonder.example`,
        subject: built.subject,
        date: date(r),
        authenticationResults: built.authenticationResults ?? null,
        received: built.received ?? null,
        body: built.body,
        links: built.links ?? [],
        attachments: built.attachments ?? [],
        synthetic: true,
      });
    }
  }
}

// Stable IDs that reveal nothing about the label or family.
const order = emails
  .map((email, index) => ({ email, key: sha256(`${SEED}:${index}`) }))
  .sort((a, b) => a.key.localeCompare(b.key));
order.forEach(({ email }, index) => {
  email.id = `p7-${String(index + 1).padStart(3, "0")}`;
});
const sorted = order.map((item) => item.email);
const dev = sorted.filter((email) => email.split === "dev");
const test = sorted.filter((email) => email.split === "test");

// Leakage checks.
const devFamilies = new Set(dev.map((email) => email.family));
const testFamilies = new Set(test.map((email) => email.family));
const sharedFamilies = [...devFamilies].filter((id) => testFamilies.has(id));
if (sharedFamilies.length)
  throw new Error(`Template leakage: ${sharedFamilies.join(", ")}`);
const text = (email: DatasetEmail) => `${email.subject} ${email.body}`;
const devShingles = dev.map((email) => shingles(text(email)));
let maxCross = 0;
let nearDuplicates = 0;
for (const item of test) {
  const s = shingles(text(item));
  for (const other of devShingles) {
    const similarity = jaccard(s, other);
    maxCross = Math.max(maxCross, similarity);
    if (similarity >= NEAR_DUPLICATE) nearDuplicates++;
  }
}
if (nearDuplicates)
  throw new Error(
    `${nearDuplicates} cross-set near duplicates (Jaccard >= ${NEAR_DUPLICATE})`,
  );

// Within-set similarity, reported for transparency: variants of one
// template family are similar by construction, which limits the effective
// diversity to the number of families and languages.
let withinNear = 0;
for (const list of [dev, test]) {
  const sets = list.map((email) => shingles(text(email)));
  for (let i = 0; i < sets.length; i++)
    for (let j = i + 1; j < sets.length; j++)
      if (jaccard(sets[i], sets[j]) >= 0.9) withinNear++;
}
const templates = new Set(
  sorted.map((email) => `${email.family}:${email.language}`),
);

const count = (list: DatasetEmail[], key: (email: DatasetEmail) => string) =>
  list.reduce<Record<string, number>>((totals, email) => {
    totals[key(email)] = (totals[key(email)] ?? 0) + 1;
    return totals;
  }, {});
mkdirSync(OUT, { recursive: true });
const devText = `${JSON.stringify(dev, null, 2)}\n`;
const testText = `${JSON.stringify(test, null, 2)}\n`;
writeFileSync(`${OUT}/dev.json`, devText);
writeFileSync(`${OUT}/test.json`, testText);
const manifest = {
  name: "mailshield-phase7-synthetic",
  generator: GENERATOR_VERSION,
  seed: SEED,
  license: "CC0-1.0",
  provenance:
    "Authored for this project; every person, organization, domain (reserved .example), and IP address (RFC 5737 documentation ranges) is fictional. No real email content.",
  warning:
    "Synthetic data. Results on it measure behaviour on these templates and are NOT proof of real-world detection accuracy.",
  total: sorted.length,
  bySplit: count(sorted, (email) => email.split),
  byLabel: count(sorted, (email) => email.label),
  bySplitAndLabel: count(sorted, (email) => `${email.split}:${email.label}`),
  byLanguage: count(sorted, (email) => email.language),
  bySplitAndLanguage: count(
    sorted,
    (email) => `${email.split}:${email.language}`,
  ),
  families: {
    dev: [...devFamilies].sort(),
    test: [...testFamilies].sort(),
  },
  leakage: {
    method:
      "Split by template family; exact duplicates rejected on normalized subject, body, links, and sender; cross-set near duplicates by word 3-gram Jaccard similarity.",
    sharedFamilies: 0,
    exactDuplicates: 0,
    nearDuplicateThreshold: NEAR_DUPLICATE,
    crossSetNearDuplicates: nearDuplicates,
    maxCrossSetSimilarity: Number(maxCross.toFixed(3)),
    withinSetPairsAtLeast90PercentSimilar: withinNear,
  },
  diversity: {
    families: devFamilies.size + testFamilies.size,
    familyLanguageTemplates: templates.size,
    note: "Variants of one family share wording and differ in names, numbers, domains, and details; the effective sample size for template-sensitive engines is closer to the number of family-language templates than to the number of emails.",
  },
  sha256: { "dev.json": sha256(devText), "test.json": sha256(testText) },
};
writeFileSync(`${OUT}/manifest.json`, `${JSON.stringify(manifest, null, 2)}\n`);
console.log(
  JSON.stringify(
    {
      ...manifest,
      families: { dev: devFamilies.size, test: testFamilies.size },
    },
    null,
    2,
  ),
);
