import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import {
  PROVIDERS,
  presentRun,
  provenanceOf,
  type RawRun,
} from "../lib/investigation/view";
import {
  DEMO_SCENARIOS,
  SCENARIO_INFO,
  demoData,
  recordedRawRun,
} from "../lib/investigation/demo";
import { demoApi } from "../components/investigation/api";

const SUMMARY = new URL(
  "../evaluation/results/2026-11-30-live-agent-deepseek/summary.json",
  import.meta.url,
);

function rawRun(extra: Partial<RawRun> = {}): RawRun {
  return {
    id: "run-1",
    storedEmailId: "email-1",
    status: "COMPLETED",
    verdict: "MALICIOUS_PHISHING",
    currentOrdinal: 7,
    errorCode: null,
    engine: "AI_AGENT",
    agentProvider: "deepseek",
    agentModel: "deepseek-flash",
    toolMode: "live",
    simulated: false,
    allowThreatIntelLookups: true,
    allowUrlSubmission: false,
    allowFileUpload: false,
    inputTokens: 10,
    outputTokens: 5,
    createdAt: new Date("2026-11-30T00:00:00Z"),
    startedAt: null,
    completedAt: null,
    stages: [
      {
        stageId: "header_analysis",
        ordinal: 3,
        status: "COMPLETED_WITH_GAPS",
        gaps: [
          {
            actionId: "ip_reputation",
            mandatory: true,
            reason: "CONSENT_REQUIRED",
            summary: "Lookups are off.",
          },
        ],
        output: {
          stageSummary: "Headers checked.",
          decision: "YES",
          trace: [{ turn: 1, text: "PRIVATE_MODEL_REASONING", calls: [] }],
          toolCalls: [
            {
              tool: "get_headers",
              args: { names: ["Subject: PRIVATE_EMAIL_SUBJECT"] },
              status: "OK",
            },
            {
              tool: "record_action",
              args: {},
              status: "REJECTED",
              note: "UNKNOWN_EVIDENCE_REFERENCE",
            },
            {
              tool: "submit_to_sandbox",
              args: {},
              status: "UNAVAILABLE",
              reason: "CONSENT_REQUIRED",
            },
          ],
        },
        evidence: [
          {
            kind: "authverify",
            dedupKey: "authverify:dmarc",
            value: "FAIL",
            observation: "SUSPICIOUS",
            source: "dns",
          },
          {
            kind: "iprep",
            dedupKey: "iprep:192.0.2.1",
            value: "SUSPICIOUS",
            observation: "SUSPICIOUS",
            source: "mock.abuseipdb",
          },
          {
            kind: "filerep",
            dedupKey: "filerep:abc",
            value: "UNKNOWN",
            observation: "UNKNOWN",
            source: "virustotal",
          },
          {
            kind: "sender",
            dedupKey: "sender:example.com",
            value: "a@example.com",
            observation: "OBSERVED",
            source: "local.email_metadata",
          },
        ],
      },
      {
        stageId: "verdict",
        ordinal: 6,
        status: "COMPLETED",
        output: {
          classification: "MALICIOUS_PHISHING",
          confidence: "HIGH",
          rationale: "Cites authverify:dmarc.",
          recommendedActions: [
            {
              type: "QUARANTINE_MESSAGE",
              target: "m1",
              reason: "r",
              evidenceRefs: ["authverify:dmarc"],
              requiresApproval: true,
              status: "PROPOSED",
            },
            { type: "BLOCK_URL", target: "U1", reason: "r", evidenceRefs: [] },
          ],
        },
      },
      {
        stageId: "post_incident",
        ordinal: 7,
        status: "COMPLETED",
        output: {
          recommendedActions: [
            // Duplicate of the verdict-stage proposal.
            { type: "BLOCK_URL", target: "U1", reason: "r", evidenceRefs: [] },
          ],
          report: { summary: "Report.", lessonsLearned: "Lesson." },
        },
      },
    ],
    events: [],
    ...extra,
  };
}

/* ---------- Privacy ---------- */

test("the browser view never contains the agent's model text or tool arguments", () => {
  const json = JSON.stringify(presentRun(rawRun()));
  assert(!json.includes("PRIVATE_MODEL_REASONING"));
  assert(!json.includes("PRIVATE_EMAIL_SUBJECT"));
  assert(!json.includes('"trace"'));
  assert(!json.includes('"args"'));
});

test("long free text is clipped", () => {
  const run = rawRun();
  (run.stages[1].output as Record<string, unknown>).rationale = "x".repeat(
    5000,
  );
  assert(presentRun(run).verdictRationale!.length <= 1200);
});

/* ---------- Live, simulated, UNKNOWN, unavailable ---------- */

test("each piece of evidence states whether it is live, local, simulated, or UNKNOWN", () => {
  const view = presentRun(rawRun());
  const by = Object.fromEntries(
    view.stages
      .flatMap((stage) => stage.evidence)
      .map((item) => [item.key, item.provenance]),
  );
  assert.deepEqual(by, {
    "authverify:dmarc": "LIVE",
    "iprep:192.0.2.1": "SIMULATED",
    "filerep:abc": "UNKNOWN",
    "sender:example.com": "LOCAL",
  });
  assert.equal(view.simulated, true, "any simulated evidence flags the run");
  assert.deepEqual(
    view.unknownResults.map((item) => item.key),
    ["filerep:abc"],
  );
  assert.equal(provenanceOf("virustotal+urlscan", "CLEAN"), "LIVE");
  assert.equal(provenanceOf("mock.virustotal", "MALICIOUS"), "SIMULATED");
});

test("checks that did not run are listed as not performed, with a reason", () => {
  const view = presentRun(rawRun());
  assert.deepEqual(
    view.missingChecks.map((gap) => [gap.action, gap.reason, gap.reasonText]),
    [["ip_reputation", "CONSENT_REQUIRED", "Your consent is required"]],
  );
  const tools = view.stages.find(
    (stage) => stage.id === "header_analysis",
  )!.toolUses;
  assert.deepEqual(
    tools.map((use) => [use.tool, use.status, use.reason]),
    [
      ["get_headers", "OK", null],
      ["record_action", "REJECTED", "UNKNOWN_EVIDENCE_REFERENCE"],
      ["submit_to_sandbox", "UNAVAILABLE", "CONSENT_REQUIRED"],
    ],
  );
  assert.deepEqual(view.rejectedCalls, [
    {
      stage: "Header analysis",
      tool: "record_action",
      reason: "UNKNOWN_EVIDENCE_REFERENCE",
    },
  ]);
});

test("providers are attributed only for real (not simulated) data", () => {
  const view = presentRun(rawRun());
  assert(view.providersUsed.includes("virustotal"));
  assert(view.providersUsed.includes("dns"));
  assert(!view.providersUsed.includes("abuseipdb"), "simulated source");
  assert.match(PROVIDERS.ipinfo.attribution, /IPinfo/);
  assert.match(PROVIDERS.virustotal.attribution, /non-commercial/);
});

/* ---------- Stages and progress ---------- */

test("all seven stages are always shown, with progress and the current stage", () => {
  const view = presentRun(
    rawRun({ status: "RUNNING", currentOrdinal: 6, verdict: null }),
  );
  assert.equal(view.stages.length, 7);
  assert.equal(view.stages[0].status, "PENDING", "missing stage rows");
  assert.equal(view.active, true);
  assert.equal(view.currentStage, "verdict");
  assert.deepEqual(view.progress, { done: 3, total: 7 });
  const done = presentRun(rawRun());
  assert.equal(done.active, false);
  assert.equal(done.currentStage, null);
});

/* ---------- Approval-gated actions ---------- */

test("recommended actions wait for approval, are deduplicated, and follow recorded decisions", () => {
  const pending = presentRun(rawRun());
  assert.deepEqual(
    pending.recommendedActions.map((item) => [item.id, item.type, item.status]),
    [
      ["a1", "QUARANTINE_MESSAGE", "PENDING_APPROVAL"],
      ["a2", "BLOCK_URL", "PENDING_APPROVAL"],
    ],
  );
  const decided = presentRun(
    rawRun({
      events: [
        { type: "USER_ACTION_APPROVED", detail: { actionId: "a1" } },
        { type: "USER_ACTION_DECLINED", detail: { actionId: "a2" } },
        // Agent events cannot approve anything.
        { type: "AGENT_ACTIONS_PROPOSED", detail: { actionId: "a1" } },
      ],
    }),
  );
  assert.deepEqual(
    decided.recommendedActions.map((item) => item.status),
    ["APPROVED", "DECLINED"],
  );
  assert.deepEqual(pending.report, {
    summary: "Report.",
    lessonsLearned: "Lesson.",
  });
});

/* ---------- Recorded and mocked demo data ---------- */

test("the recorded demo replays the live run unchanged and labels every input's origin", () => {
  const bytes = readFileSync(SUMMARY);
  const hash = createHash("sha256").update(bytes).digest("hex");
  const summary = JSON.parse(bytes.toString("utf8"));
  const data = demoData("recorded");
  assert.equal(SCENARIO_INFO.recorded.origin, "RECORDED");
  assert.equal(data.run.verdict, summary.verdict);
  assert.equal(data.run.toolMode, "live");
  assert.equal(data.run.simulated, false);
  assert.equal(
    data.run.stages.flatMap((stage) => stage.evidence).length,
    summary.stages.flatMap((stage: { evidence: string[] }) => stage.evidence)
      .length,
  );
  assert(
    data.run.stages
      .flatMap((stage) => stage.evidence)
      .every((item) => item.provenance !== "SIMULATED"),
  );
  for (const id of ["virustotal", "ipinfo", "abuseipdb", "urlscan", "dns"])
    assert(data.run.providersUsed.includes(id as never), id);
  assert.equal(data.engines.behavioral, null, "Behavioral AI did not run");
  assert.equal(data.engines.indicator.origin, "RECONSTRUCTED");
  assert.equal(data.risk!.verdict, "MALICIOUS");
  assert(data.risk!.confidence.score < 1);
  assert.equal(data.integrations.anyrun, false, "ANY.RUN stays inactive");
  assert.equal(data.run.consent.fileUpload, false);
  // Reading the recorded file never changes it.
  assert.equal(
    createHash("sha256").update(readFileSync(SUMMARY)).digest("hex"),
    hash,
  );
  assert.equal(recordedRawRun().stages.length, 7);
});

test("every mocked scenario is labelled mocked and its tool results are simulated", () => {
  for (const scenario of DEMO_SCENARIOS.filter((item) => item !== "recorded")) {
    const data = demoData(scenario);
    assert.equal(SCENARIO_INFO[scenario].origin, "MOCKED", scenario);
    assert.equal(data.run.toolMode, "mock", scenario);
    assert.equal(data.engines.behavioral?.origin, "MOCKED", scenario);
    for (const view of [data.run, ...data.frames.map((frame) => frame.run)])
      for (const item of view.stages.flatMap((stage) => stage.evidence))
        if (item.source.includes("mock."))
          assert.equal(item.provenance, "SIMULATED", `${scenario} ${item.key}`);
    for (const risk of [data.risk, ...data.frames.map((f) => f.risk)])
      assert(
        !risk?.evidence.some((item) => item.class === "CONFIRMED_MALICIOUS"),
        "simulated results are never confirmed",
      );
  }
});

test("unavailable services and missing consent never produce a BENIGN result", () => {
  const data = demoData("unavailable");
  assert.equal(data.run.verdict, "INCONCLUSIVE");
  assert(data.run.missingChecks.length >= 2);
  assert(data.run.unknownResults.length >= 1);
  assert.notEqual(data.risk!.verdict, "BENIGN");
  assert.notEqual(data.risk!.completeness.level, "COMPLETE");
});

/* ---------- Client states (in-memory demo client) ---------- */

test("the demo client advances a running investigation to completion", async () => {
  const data = demoData("running");
  const api = demoApi(data);
  let snapshot = await api.get(data.run.runId);
  let steps = 0;
  while (snapshot.run.active && steps++ < 20)
    snapshot = await api.get(data.run.runId);
  assert.equal(snapshot.run.status, "COMPLETED");
  assert.equal(snapshot.run.progress.done, 7);
  assert(snapshot.risk);
  assert(
    snapshot.run.recommendedActions.every(
      (item) => item.status === "PENDING_APPROVAL",
    ),
    "nothing is approved or executed automatically",
  );
});

test("the demo client supports cancel, resume after failure, and a stalled run", async () => {
  const running = demoApi(demoData("running"));
  await running.get("x");
  const cancelled = await running.cancel("x");
  assert.equal(cancelled.run.status, "CANCELLED");
  assert.equal(cancelled.run.active, false);
  assert(cancelled.run.stages.some((stage) => stage.status === "COMPLETED"));

  const failedData = demoData("failed");
  assert.equal(failedData.run.status, "FAILED");
  const failed = demoApi(failedData);
  assert.equal((await failed.get("x")).run.status, "FAILED", "no auto-resume");
  const resumed = await failed.retry("x");
  assert.equal(resumed.run.active, true);
  assert(
    resumed.run.stages
      .slice(0, 3)
      .every((stage) => stage.status === "COMPLETED"),
    "completed stages are kept",
  );

  const stalled = demoApi(demoData("timeout"));
  const first = await stalled.get("x");
  const second = await stalled.get("x");
  assert.deepEqual(second.run, first.run, "no progress is reported");
  assert(stalled.stallMs > 0);
});

test("approving an action in the client only records the decision", async () => {
  const api = demoApi(demoData("recorded"));
  const snapshot = await api.decide("x", "a1", "APPROVED");
  const action = snapshot.run.recommendedActions.find(
    (item) => item.id === "a1",
  )!;
  assert.equal(action.status, "APPROVED");
  assert(
    snapshot.run.recommendedActions
      .filter((item) => item.id !== "a1")
      .every((item) => item.status === "PENDING_APPROVAL"),
  );
});
