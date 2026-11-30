import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import type { DatasetEmail } from "../evaluation/phase7/kit";

/* Phase 7: integrity, leakage, and safety of the committed labeled dataset. */
const DIR = "evaluation/datasets/phase7";
const read = (name: string) => readFileSync(`${DIR}/${name}`, "utf8");
const manifest = JSON.parse(read("manifest.json"));
const dev = JSON.parse(read("dev.json")) as DatasetEmail[];
const heldOut = JSON.parse(read("test.json")) as DatasetEmail[];
const all = [...dev, ...heldOut];

test("dataset files match the manifest hashes (the held-out set is unchanged)", () => {
  for (const name of ["dev.json", "test.json"])
    assert.equal(
      createHash("sha256").update(read(name)).digest("hex"),
      manifest.sha256[name],
      name,
    );
});

test("the dataset has the approved class distribution, both languages, and unique IDs", () => {
  assert.equal(all.length, 500);
  const byLabel = (label: string) =>
    all.filter((e) => e.label === label).length;
  assert.deepEqual(
    {
      PHISHING: byLabel("PHISHING"),
      LEGITIMATE: byLabel("LEGITIMATE"),
      SUSPICIOUS: byLabel("SUSPICIOUS"),
      SPAM_BULK: byLabel("SPAM_BULK"),
      AMBIGUOUS: byLabel("AMBIGUOUS"),
    },
    {
      PHISHING: 150,
      LEGITIMATE: 150,
      SUSPICIOUS: 75,
      SPAM_BULK: 75,
      AMBIGUOUS: 50,
    },
  );
  assert.equal(new Set(all.map((e) => e.id)).size, 500);
  for (const set of [dev, heldOut]) {
    assert(set.some((e) => e.language === "ar"));
    assert(set.some((e) => e.language === "en"));
    for (const label of [
      "PHISHING",
      "LEGITIMATE",
      "SUSPICIOUS",
      "SPAM_BULK",
      "AMBIGUOUS",
    ])
      assert(
        set.some((e) => e.label === label),
        `${label} in every set`,
      );
  }
  for (const email of all.filter((e) => e.label === "AMBIGUOUS"))
    assert.deepEqual(email.acceptable, ["SUSPICIOUS", "INCONCLUSIVE"]);
  for (const email of all) {
    assert(email.synthetic === true);
    assert(email.rationale.length > 10, "every label has a rationale");
  }
});

test("no template family, and no near-identical text, crosses from development to held-out", () => {
  const devFamilies = new Set(dev.map((e) => e.family));
  assert.equal(heldOut.filter((e) => devFamilies.has(e.family)).length, 0);
  assert.equal(manifest.leakage.sharedFamilies, 0);
  assert.equal(manifest.leakage.crossSetNearDuplicates, 0);
  assert(manifest.leakage.maxCrossSetSimilarity < 0.6);
  // Exact duplicates across the whole dataset.
  const keys = all.map(
    (e) =>
      `${e.from}|${e.subject}|${e.body}|${e.links.map((l) => l.url).join(" ")}`,
  );
  assert.equal(new Set(keys).size, keys.length);
});

test("data safety: only reserved .example domains, documentation IP ranges, and no real addresses", () => {
  const hosts = (email: DatasetEmail) => {
    const out: string[] = [];
    const addressHosts = (text: string | null) =>
      [...(text ?? "").matchAll(/@([a-z0-9.-]+)/gi)].map((m) => m[1]);
    out.push(...addressHosts(email.from));
    out.push(...addressHosts(email.replyTo));
    out.push(...addressHosts(email.returnPath));
    out.push(...addressHosts(email.to));
    out.push(
      ...[
        ...(email.authenticationResults ?? "").matchAll(
          /=([a-z0-9.-]+\.[a-z]+)/gi,
        ),
      ].map((m) => m[1]),
    );
    if (email.received) out.push(email.received.fromHost);
    for (const link of email.links) out.push(new URL(link.url).hostname);
    return out.map((host) => host.toLowerCase());
  };
  for (const email of all) {
    for (const host of hosts(email))
      assert(
        host.endsWith(".example") ||
          host.endsWith(".test") ||
          /^(192\.0\.2|198\.51\.100|203\.0\.113)\./.test(host),
        `${email.id}: ${host}`,
      );
    if (email.received)
      assert(
        /^(192\.0\.2|198\.51\.100|203\.0\.113)\./.test(email.received.ip),
        email.received.ip,
      );
    for (const file of email.attachments)
      assert.match(file.sha256, /^[0-9a-f]{64}$/, "hashes only, no file bytes");
  }
});

test("metric definitions: positive = PHISHING, negative = LEGITIMATE + SPAM_BULK, INCONCLUSIVE is a non-detection, nothing excluded", async () => {
  const m = await import("../evaluation/phase7/metrics");
  const e = (label: string, family = "f") =>
    ({
      label,
      family,
      acceptable:
        label === "AMBIGUOUS" ? ["SUSPICIOUS", "INCONCLUSIVE"] : undefined,
      language: "en",
      techniques: [],
    }) as never;
  const rows = [
    { email: e("PHISHING"), prediction: "PHISHING" as const }, // TP
    { email: e("PHISHING"), prediction: "SUSPICIOUS" as const }, // TP (warned)
    { email: e("PHISHING"), prediction: "INCONCLUSIVE" as const }, // FN (abstained)
    { email: e("LEGITIMATE"), prediction: "SUSPICIOUS" as const }, // FP
    { email: e("SPAM_BULK"), prediction: "SPAM_BULK" as const }, // TN
    { email: e("LEGITIMATE"), prediction: "INCONCLUSIVE" as const }, // TN (abstained)
    { email: e("SUSPICIOUS"), prediction: "LEGITIMATE" as const },
    { email: e("AMBIGUOUS"), prediction: "INCONCLUSIVE" as const },
  ];
  const b = m.binary(rows, m.isPhishing, m.isNegative);
  assert.deepEqual([b.tp, b.fn, b.fp, b.tn, b.n], [2, 1, 1, 2, 6]);
  assert.equal(b.recall, 0.6667);
  assert.equal(b.precision, 0.6667);
  assert.equal(b.falsePositiveRate, 0.3333);
  assert.equal(b.abstainedOnPositives, 1);
  const s = m.secondary(rows);
  assert.equal(s.suspiciousWarningRate, 0);
  assert.equal(s.ambiguousAcceptableRate, 1);
  const c = m.confusion(rows);
  assert.equal(
    Object.values(c).reduce(
      (t, row) => t + Object.values(row).reduce((a, n) => a + n, 0),
      0,
    ),
    rows.length,
    "every case is in the confusion matrix",
  );
  const ci = m.wilson(95, 100)!;
  assert(ci.low < 0.95 && ci.high > 0.95 && ci.high <= 1);
});
