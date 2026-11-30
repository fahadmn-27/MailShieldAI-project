import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

/*
 * Phase 7b: integrity, independence, and safety of the development
 * supplement and the new final evaluation set. The final set was frozen
 * (committed) before any Phase 7b detection change.
 */
type Email = {
  id: string;
  split: string;
  family: string;
  label: string;
  acceptable?: string[];
  language: string;
  from: string;
  replyTo: string | null;
  returnPath: string | null;
  to: string;
  subject: string;
  body: string;
  authenticationResults: string | null;
  received: { fromHost: string; ip: string } | null;
  links: { url: string }[];
  attachments: { sha256: string }[];
  inReplyTo: string | null;
  references: string | null;
  rationale: string;
  synthetic: boolean;
};
const read = (dir: string, name: string) =>
  readFileSync(`evaluation/datasets/${dir}/${name}`, "utf8");
const manifest = JSON.parse(read("phase7b", "manifest.json"));
const supplement = JSON.parse(
  read("phase7b", "dev-supplement.json"),
) as Email[];
const final = JSON.parse(read("phase7b", "final.json")) as Email[];
const phase7 = [
  ...JSON.parse(read("phase7", "dev.json")),
  ...JSON.parse(read("phase7", "test.json")),
] as Email[];

/** Frozen hash of the final set; any change to it fails this test. */
const FINAL_SHA256 =
  "58ab2624604486b5f850b2d017298965cf5ba838d84cdd95b30f363a19ed9f68";

test("Phase 7b files match the manifest, and the final set matches its frozen hash", () => {
  for (const name of ["dev-supplement.json", "final.json"])
    assert.equal(
      createHash("sha256").update(read("phase7b", name)).digest("hex"),
      manifest.sha256[name],
      name,
    );
  assert.equal(manifest.sha256["final.json"], FINAL_SHA256);
});

test("the final set has the approved class proportions, three language groups, and unique IDs", () => {
  const count = (list: Email[], label: string) =>
    list.filter((e) => e.label === label).length;
  assert.deepEqual(
    ["PHISHING", "LEGITIMATE", "SUSPICIOUS", "SPAM_BULK", "AMBIGUOUS"].map(
      (label) => count(final, label),
    ),
    [75, 75, 38, 37, 25],
  );
  for (const language of ["en", "ar", "mixed"])
    assert(
      final.some((e) => e.language === language),
      language,
    );
  const ids = [...supplement, ...final, ...phase7].map((e) => e.id);
  assert.equal(new Set(ids).size, ids.length);
  for (const email of [...supplement, ...final]) {
    assert(email.synthetic === true);
    assert(email.rationale.length > 10);
    if (email.label === "AMBIGUOUS")
      assert.deepEqual(email.acceptable, ["SUSPICIOUS", "INCONCLUSIVE"]);
  }
});

test("independence: no family or near-identical text shared with any development or earlier set", () => {
  const families = (list: Email[]) => new Set(list.map((e) => e.family));
  const finalFamilies = families(final);
  for (const other of [supplement, phase7])
    for (const family of families(other))
      assert(!finalFamilies.has(family), family);
  assert.equal(manifest.leakage.sharedFamilies, 0);
  assert.equal(manifest.leakage.finalVsAllDevelopment.near, 0);
  assert.equal(manifest.leakage.finalVsOriginalHeldOut.near, 0);
  // The final set is addressed to a different organization.
  assert(final.every((e) => e.to.endsWith("@tailspingroup.example")));
  assert(supplement.every((e) => !e.to.endsWith("@tailspingroup.example")));
});

test("data safety: only .example hosts and documentation IPs; attachment hashes only", () => {
  for (const email of [...supplement, ...final]) {
    const hosts = [
      ...[email.from, email.replyTo, email.returnPath, email.to]
        .join(" ")
        .matchAll(/@([a-z0-9.-]+)/gi),
    ].map((m) => m[1]);
    for (const link of email.links) hosts.push(new URL(link.url).hostname);
    if (email.received) hosts.push(email.received.fromHost);
    for (const host of hosts)
      assert(host.toLowerCase().endsWith(".example"), `${email.id}: ${host}`);
    if (email.received)
      assert.match(
        email.received.ip,
        /^(192\.0\.2|198\.51\.100|203\.0\.113)\./,
      );
    for (const file of email.attachments)
      assert.match(file.sha256, /^[0-9a-f]{64}$/);
  }
});
