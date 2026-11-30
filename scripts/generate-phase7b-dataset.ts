/*
 * Generates the Phase 7b synthetic data (CC0), deterministically:
 *
 *   npx tsx scripts/generate-phase7b-dataset.ts
 *
 * - dev-supplement.json (150): new development families, used for tuning
 *   together with the original Phase 7 development set.
 * - final.json (250): a NEW independent final evaluation set, written and
 *   committed before any Phase 7b detection change, never used for tuning,
 *   and evaluated only with --final (every run logged).
 *
 * The original Phase 7 files are read only, to check leakage; they are not
 * changed. Families, organizations, and recipients differ from Phase 7.
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { date, rng, type DatasetEmail } from "../evaluation/phase7/kit";
import {
  HOMES,
  PEOPLE7B,
  sha256,
  type Family7b,
  type Label7b,
  type Lang7b,
} from "../evaluation/phase7b/kit";
import { FINAL_FAMILIES } from "../evaluation/phase7b/families-final";
import { DEV_SUPPLEMENT_FAMILIES } from "../evaluation/phase7b/families-dev";

export type DatasetEmail7b = Omit<DatasetEmail, "split" | "language"> & {
  split: "dev-supplement" | "final";
  language: Lang7b;
  inReplyTo: string | null;
  references: string | null;
  listId: string | null;
};

const SEED = 20261201;
const GENERATOR_VERSION = "phase7b-dataset-1.0.0";
const OUT = "evaluation/datasets/phase7b";
const NEAR_DUPLICATE = 0.6;
const SETS = {
  "dev-supplement": {
    families: DEV_SUPPLEMENT_FAMILIES,
    home: HOMES.devSupplement,
    targets: {
      PHISHING: 60,
      LEGITIMATE: 50,
      SUSPICIOUS: 15,
      SPAM_BULK: 15,
      AMBIGUOUS: 10,
    },
    idPrefix: "p7d",
  },
  final: {
    families: FINAL_FAMILIES,
    home: HOMES.final,
    targets: {
      PHISHING: 75,
      LEGITIMATE: 75,
      SUSPICIOUS: 38,
      SPAM_BULK: 37,
      AMBIGUOUS: 25,
    },
    idPrefix: "p7f",
  },
} as const;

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
const textOf = (email: { subject: string; body: string }) =>
  `${email.subject} ${email.body}`;
const firstName = (name: string) => name.split(" ")[0];
const local = (name: string) =>
  firstName(name)
    .toLowerCase()
    .replace(/[^a-z]/g, "");

const seen = new Set<string>();
const output: Record<keyof typeof SETS, DatasetEmail7b[]> = {
  "dev-supplement": [],
  final: [],
};
for (const [split, set] of Object.entries(SETS) as [
  keyof typeof SETS,
  (typeof SETS)[keyof typeof SETS],
][]) {
  const byLabel = new Map<Label7b, Family7b[]>();
  for (const family of set.families)
    byLabel.set(family.label, [...(byLabel.get(family.label) ?? []), family]);
  for (const [label, target] of Object.entries(set.targets) as [
    Label7b,
    number,
  ][]) {
    const families = byLabel.get(label) ?? [];
    if (!families.length) throw new Error(`${split}: no ${label} families`);
    const base = Math.floor(target / families.length);
    let remainder = target - base * families.length;
    for (const family of families) {
      const count = base + (remainder-- > 0 ? 1 : 0);
      for (let n = 0; n < count; n++) {
        const lang = family.languages[n % family.languages.length];
        const pool = PEOPLE7B[lang === "en" ? "en" : "ar"];
        let built;
        let key = "";
        let recipient = "";
        for (let attempt = 0; attempt < 60; attempt++) {
          recipient = r.pick(pool);
          const ctx = {
            home: set.home,
            colleague: r.pick(pool.filter((p) => p !== recipient)),
            recipient: firstName(recipient),
          };
          built = family.build(r, lang, ctx);
          const greeting =
            lang === "en"
              ? r.pick([
                  `Hi ${ctx.recipient},`,
                  `Dear ${ctx.recipient},`,
                  `${ctx.recipient},`,
                  "Hello,",
                  "",
                ])
              : r.pick([
                  `مرحباً ${ctx.recipient}،`,
                  `أهلاً ${ctx.recipient}،`,
                  `الأستاذ ${ctx.recipient} المحترم،`,
                  "السلام عليكم،",
                  "",
                ]);
          built = {
            ...built,
            body: greeting ? `${greeting}\n\n${built.body}` : built.body,
          };
          key = sha256(
            `${built.from}\n${built.subject}\n${built.body}\n${(built.links ?? []).map((l) => l.url).join(" ")}`
              .toLowerCase()
              .replace(/\s+/g, " "),
          );
          if (!seen.has(key)) break;
          built = undefined;
        }
        if (!built) throw new Error(`No unique variant of ${family.id}`);
        seen.add(key);
        output[split].push({
          id: "",
          split,
          family: family.id,
          label,
          ...(family.acceptable ? { acceptable: family.acceptable } : {}),
          language: lang,
          techniques: [
            ...family.techniques,
            ...(lang === "mixed" ? ["mixed-language"] : []),
          ],
          rationale: family.rationale,
          from: built.from,
          replyTo: built.replyTo ?? null,
          returnPath: built.returnPath ?? null,
          to: `${local(recipient) || r.pick(["staff", "employee", "team"])}${r.int(1, 99)}@${set.home.domain}`,
          subject: built.subject,
          date: date(r),
          authenticationResults: built.authenticationResults ?? null,
          received: built.received ?? null,
          body: built.body,
          links: built.links ?? [],
          attachments: built.attachments ?? [],
          inReplyTo: built.inReplyTo ?? null,
          references: built.references ?? null,
          listId: built.listId ?? null,
          synthetic: true,
        });
      }
    }
  }
  // Stable IDs that reveal nothing about the label or family.
  const order = output[split]
    .map((email, index) => ({ email, k: sha256(`${SEED}:${split}:${index}`) }))
    .sort((a, b) => a.k.localeCompare(b.k))
    .map((item) => item.email);
  order.forEach((email, index) => {
    email.id = `${set.idPrefix}-${String(index + 1).padStart(3, "0")}`;
  });
  output[split] = order;
}

// Leakage checks: against each other and against both original Phase 7 files.
const phase7 = ["dev", "test"].flatMap(
  (name) =>
    JSON.parse(
      readFileSync(`evaluation/datasets/phase7/${name}.json`, "utf8"),
    ) as DatasetEmail[],
);
const familiesOf = (list: { family: string }[]) =>
  new Set(list.map((e) => e.family));
const allPhase7Families = familiesOf(phase7);
const devFamilies = familiesOf(output["dev-supplement"]);
const finalFamilies = familiesOf(output.final);
const shared = [...finalFamilies].filter(
  (f) => devFamilies.has(f) || allPhase7Families.has(f),
);
if (shared.length) throw new Error(`Family leakage: ${shared.join(", ")}`);

function maxSimilarity(
  a: { subject: string; body: string }[],
  b: { subject: string; body: string }[],
) {
  const bs = b.map((e) => shingles(textOf(e)));
  let max = 0;
  let near = 0;
  for (const item of a) {
    const s = shingles(textOf(item));
    for (const other of bs) {
      const sim = jaccard(s, other);
      max = Math.max(max, sim);
      if (sim >= NEAR_DUPLICATE) near++;
    }
  }
  return { max: Number(max.toFixed(3)), near };
}
const finalVsDev = maxSimilarity(output.final, [
  ...output["dev-supplement"],
  ...phase7.filter((e) => e.split === "dev"),
]);
const finalVsOldTest = maxSimilarity(
  output.final,
  phase7.filter((e) => e.split === "test"),
);
const supplementVsOldTest = maxSimilarity(
  output["dev-supplement"],
  phase7.filter((e) => e.split === "test"),
);
for (const [name, check] of Object.entries({ finalVsDev, finalVsOldTest }))
  if (check.near)
    throw new Error(
      `${name}: ${check.near} near duplicates (Jaccard >= ${NEAR_DUPLICATE})`,
    );

const count = <T>(list: T[], key: (item: T) => string) =>
  list.reduce<Record<string, number>>((totals, item) => {
    totals[key(item)] = (totals[key(item)] ?? 0) + 1;
    return totals;
  }, {});
mkdirSync(OUT, { recursive: true });
const files: Record<string, string> = {};
for (const split of Object.keys(output) as (keyof typeof output)[]) {
  files[`${split}.json`] = `${JSON.stringify(output[split], null, 2)}\n`;
  writeFileSync(`${OUT}/${split}.json`, files[`${split}.json`]);
}
const manifest = {
  name: "mailshield-phase7b-synthetic",
  generator: GENERATOR_VERSION,
  seed: SEED,
  license: "CC0-1.0",
  provenance:
    "Authored for this project after the Phase 7 held-out set was observed; every person, organization, domain (reserved .example), and IP address (RFC 5737) is fictional. No real email content.",
  warning:
    "Synthetic data. Results on it measure behaviour on these templates and are NOT proof of real-world detection accuracy.",
  protocol: {
    "dev-supplement.json":
      "Development: may be used for tuning together with evaluation/datasets/phase7/dev.json.",
    "final.json":
      "Final evaluation: frozen before any Phase 7b detection change; never used for tuning; evaluated only with --final, and every run is logged in evaluation/results/phase7b-final-runs.jsonl.",
    "phase7/test.json":
      "The original held-out set has been observed once (2026-11-30). It is kept unchanged and reported for continuity, but it is no longer an untouched test set.",
  },
  authorNote:
    "The same author wrote the final families and the later detection changes. Freezing the set in a commit before the changes prevents tuning against it, but not shared assumptions; a public real-mail set is the stronger check.",
  sets: Object.fromEntries(
    (Object.keys(output) as (keyof typeof output)[]).map((split) => [
      split,
      {
        total: output[split].length,
        byLabel: count(output[split], (e) => e.label),
        byLanguage: count(output[split], (e) => e.language),
        families: [...familiesOf(output[split])].sort(),
        recipientDomain: SETS[split].home.domain,
      },
    ]),
  ),
  leakage: {
    method:
      "Split by template family (no family shared with each other or with Phase 7); exact duplicates rejected; near duplicates by word 3-gram Jaccard.",
    sharedFamilies: 0,
    nearDuplicateThreshold: NEAR_DUPLICATE,
    finalVsAllDevelopment: finalVsDev,
    finalVsOriginalHeldOut: finalVsOldTest,
    devSupplementVsOriginalHeldOut: supplementVsOldTest,
  },
  sha256: Object.fromEntries(
    Object.entries(files).map(([name, text]) => [name, sha256(text)]),
  ),
};
writeFileSync(`${OUT}/manifest.json`, `${JSON.stringify(manifest, null, 2)}\n`);
console.log(
  JSON.stringify(
    {
      ...manifest,
      sets: Object.fromEntries(
        Object.entries(manifest.sets).map(([k, v]) => [
          k,
          { ...v, families: v.families.length },
        ]),
      ),
    },
    null,
    2,
  ),
);
