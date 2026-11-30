/* eslint-disable @typescript-eslint/no-explicit-any */
import test from "node:test";
import assert from "node:assert/strict";
import {
  LABELS,
  LABEL_KEYS,
  desiredLabels,
  labelPlan,
  qualifiesForMaliciousLabel,
  LABEL_PENDING_UPDATE,
} from "../lib/gmail/label-core";

test("the six MailShield labels exist with Gmail palette colours and a parent", () => {
  assert.deepEqual(
    LABEL_KEYS.map((key) => LABELS[key].name),
    [
      "MailShield/Low Risk",
      "MailShield/Suspicious",
      "MailShield/High Risk",
      "MailShield/Malicious",
      "MailShield/Inconclusive",
      "MailShield/Deep Checked",
    ],
  );
  for (const key of LABEL_KEYS) {
    assert(LABELS[key].colors.length >= 1, key);
    for (const color of LABELS[key].colors) {
      assert.match(color.backgroundColor, /^#[0-9a-f]{6}$/);
      assert.match(color.textColor, /^#[0-9a-f]{6}$/);
    }
    assert(!/safe/i.test(LABELS[key].name), "no label claims safety");
  }
  assert.match(LABELS.LOW_RISK.description, /not a confirmation of safety/);
});

test("Basic Analysis maps to a preliminary severity, never Malicious or safe", () => {
  const map = (classification: any) =>
    desiredLabels({
      basic: { classification },
      deep: null,
      userMarkedNotThreat: false,
    });
  assert.deepEqual(map("HIGH_RISK"), {
    severity: "HIGH_RISK",
    deepChecked: false,
    basis: "BASIC",
  });
  assert.equal(map("SUSPICIOUS").severity, "SUSPICIOUS");
  assert.equal(map("LOW_RISK").severity, "LOW_RISK");
  assert.equal(map("INCONCLUSIVE").severity, "INCONCLUSIVE");
  for (const value of ["HIGH_RISK", "SUSPICIOUS", "LOW_RISK", "INCONCLUSIVE"])
    assert.notEqual(map(value).severity, "MALICIOUS");
});

test("Malicious is reserved for a Deep Check with confirmed malicious evidence", () => {
  const deep = (verdict: any, confirmedMalicious: boolean) =>
    desiredLabels({
      basic: null,
      deep: { verdict, confirmedMalicious },
      userMarkedNotThreat: false,
    });
  assert.deepEqual(deep("MALICIOUS", true), {
    severity: "MALICIOUS",
    deepChecked: true,
    basis: "DEEP_CHECK",
  });
  assert.equal(
    deep("MALICIOUS", false).severity,
    "HIGH_RISK",
    "high score without confirmation",
  );
  assert.equal(deep("SUSPICIOUS", false).severity, "SUSPICIOUS");
  assert.equal(deep("INCONCLUSIVE", false).severity, "INCONCLUSIVE");
  assert.equal(deep("BENIGN", false).severity, "LOW_RISK");
  assert.equal(deep("SPAM_BULK", false).severity, "LOW_RISK");
  assert.equal(
    deep("BENIGN", false).deepChecked,
    true,
    "coverage label kept separate",
  );
});

test("a Deep Check result always wins over Basic Analysis, whatever arrives later", () => {
  const result = desiredLabels({
    basic: { classification: "HIGH_RISK" },
    deep: { verdict: "SUSPICIOUS", confirmedMalicious: false },
    userMarkedNotThreat: false,
  });
  assert.deepEqual(result, {
    severity: "SUSPICIOUS",
    deepChecked: true,
    basis: "DEEP_CHECK",
  });
});

test("marking 'not a threat' removes the severity label but keeps Deep Checked", () => {
  const result = desiredLabels({
    basic: { classification: "HIGH_RISK" },
    deep: { verdict: "MALICIOUS", confirmedMalicious: true },
    userMarkedNotThreat: true,
  });
  assert.deepEqual(result, {
    severity: null,
    deepChecked: true,
    basis: "DEEP_CHECK",
  });
});

test("label changes touch only MailShield labels, replace outdated ones, and are idempotent", () => {
  const ids = {
    LOW_RISK: "L1",
    SUSPICIOUS: "L2",
    HIGH_RISK: "L3",
    MALICIOUS: "L4",
    INCONCLUSIVE: "L5",
    DEEP_CHECKED: "L6",
  };
  const current = ["INBOX", "UNREAD", "Label_user_work", "L3", "legacy-high"];
  const plan = labelPlan(current, ids, ["legacy-high"], {
    severity: "MALICIOUS",
    deepChecked: true,
  });
  assert.deepEqual(plan.addLabelIds.sort(), ["L4", "L6"]);
  assert.deepEqual(plan.removeLabelIds.sort(), ["L3", "legacy-high"]);
  for (const untouched of ["INBOX", "UNREAD", "Label_user_work"]) {
    assert(!plan.removeLabelIds.includes(untouched));
    assert(!plan.allowed.includes(untouched));
  }
  assert.deepEqual(plan.keys, ["MALICIOUS", "DEEP_CHECKED"]);
  // Applying again changes nothing.
  const after = ["INBOX", "UNREAD", "Label_user_work", "L4", "L6"];
  const again = labelPlan(after, ids, ["legacy-high"], {
    severity: "MALICIOUS",
    deepChecked: true,
  });
  assert.deepEqual([again.addLabelIds, again.removeLabelIds], [[], []]);
  // Removal mode: only MailShield labels go.
  const removal = labelPlan(after, ids, [], {
    severity: null,
    deepChecked: false,
  });
  assert.deepEqual(removal.removeLabelIds.sort(), ["L4", "L6"]);
});

test("Malicious label policy: verified evidence qualifies from external or reliable local verification, never mocked", () => {
  const item = (over: Record<string, unknown>) =>
    ({
      class: "CONFIRMED_MALICIOUS",
      tier: "EXTERNAL",
      simulated: false,
      ...over,
    }) as any;
  assert.equal(qualifiesForMaliciousLabel(item({})), true, "live service");
  assert.equal(
    qualifiesForMaliciousLabel(item({ tier: "VERIFIED" })),
    true,
    "independently verified locally",
  );
  assert.equal(
    qualifiesForMaliciousLabel(item({ tier: "LOCAL_ANALYSIS" })),
    true,
    "reliable local analysis",
  );
  assert.equal(qualifiesForMaliciousLabel(item({ simulated: true })), false);
  assert.equal(
    qualifiesForMaliciousLabel(item({ tier: "VERIFIED", simulated: true })),
    false,
    "simulated local evidence never qualifies",
  );
  for (const tier of ["REPORTED", "RULE", null])
    assert.equal(qualifiesForMaliciousLabel(item({ tier })), false, `${tier}`);
  for (const cls of ["SUSPICIOUS", "UNKNOWN", "MISSING_CHECK"])
    assert.equal(qualifiesForMaliciousLabel(item({ class: cls })), false);
});

test("queuing a label update always bumps the generation", () => {
  assert.equal(LABEL_PENDING_UPDATE.gmailLabelStatus, "PENDING");
  assert.deepEqual(LABEL_PENDING_UPDATE.gmailLabelGeneration, {
    increment: 1,
  });
});
