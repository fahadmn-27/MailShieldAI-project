import test from "node:test";
import assert from "node:assert/strict";
import {
  loadServerModules,
  skipReason,
  uniqueId,
  startAuthorizedRun,
} from "./helpers";
import { PHISHING_PLAYBOOK } from "../../lib/playbook/definition";
import { createAgentExecutors } from "../../lib/playbook/agent/executor";
import { ScriptedAnalystProvider } from "../../lib/playbook/agent/providers/scripted";
import { mockBackend } from "../../lib/playbook/tools/external";

/* eslint-disable @typescript-eslint/no-explicit-any */
let cached: any = null;
async function modules() {
  if (cached) return cached;
  const { load } = await loadServerModules();
  cached = {
    prisma: (await load("lib/db.ts")).prisma,
    storeEmlUpload: (await load("lib/eml.ts")).storeEmlUpload,
    orchestrator: await load("lib/playbook/orchestrator.ts"),
    risk: await load("lib/risk/service.ts"),
  };
  return cached;
}
test.after(async () => {
  if (cached) await cached.prisma.$disconnect();
});

const phishing = () =>
  new File(
    [
      [
        "Received: from origin.example (origin.example [45.155.205.233]) by mx.example; Mon, 28 Sep 2026 10:00:02 +0000",
        "Authentication-Results: mx.example; spf=fail; dkim=fail; dmarc=fail",
        "From: IT Support <it@external.example>",
        "Reply-To: helpdesk@different.example",
        "To: user@example.net",
        "Subject: URGENT: verify your password",
        `Message-ID: <${uniqueId("m")}@external.example>`,
        "MIME-Version: 1.0",
        "Content-Type: text/html; charset=utf-8",
        "",
        '<p>Verify your password immediately.</p><a href="https://xn--paypl-3ve.example/login">https://paypal.example/login</a>',
      ].join("\r\n"),
    ],
    "phishing.eml",
  );

test(
  "the risk service correlates stored engine results, is idempotent and owner-only, and never edits engine results",
  { skip: skipReason },
  async () => {
    const m = await modules();
    const userId = uniqueId("user");
    const otherId = uniqueId("user");
    await m.prisma.user.createMany({
      data: [
        // AI consent: the test drives an AI-agent run.
        { id: userId, email: `${userId}@example.test`, analysisEnabled: true },
        { id: otherId, email: `${otherId}@example.test` },
      ],
    });
    try {
      const email = await m.storeEmlUpload(userId, phishing());
      // Indicator engine only: no AI report yet, so its checks are recomputed locally.
      const first = await m.risk.computeRiskAssessment(userId, email.id);
      assert.equal(
        first.assessment.engines.indicator.detail.origin,
        "RECOMPUTED",
      );
      assert.equal(first.assessment.engines.behavioral.stance, "NOT_RUN");
      assert.equal(first.assessment.engines.playbook.stance, "NOT_RUN");
      assert.notEqual(first.assessment.verdict, "BENIGN");
      const again = await m.risk.computeRiskAssessment(userId, email.id);
      assert.equal(again.id, first.id, "same inputs are stored once");
      await assert.rejects(
        () => m.risk.computeRiskAssessment(otherId, email.id),
        /EMAIL_NOT_FOUND/,
      );

      // A stored Behavioral report (with its Indicator findings) is read, not changed.
      const report = await m.prisma.analysisReport.create({
        data: {
          storedEmailId: email.id,
          userId,
          version: 1,
          classification: "PHISHING",
          aiScore: 88,
          deterministicContribution: 34,
          finalScore: 100,
          severity: "HIGH",
          confidence: "HIGH",
          overview: "Credential phishing.",
          interpretations: [],
          suspiciousLocations: [],
          attackMethod: "Credential harvesting",
          recommendedActions: ["Do not click"],
          limitations: ["test"],
          checkVersion: "checks-1.0.0",
          promptVersion: "p",
          scoringVersion: "hybrid-1.0.0",
          modelIdentifier: "test/model",
          evidence: {
            create: [
              {
                source: "BODY",
                label: "Urgency",
                exactValue: "Verify your password immediately.",
              },
            ],
          },
          findings: {
            create: [
              {
                checkId: "sender.reply_to_domain_mismatch",
                severity: "MEDIUM",
                explanation: "x",
                supportingValue: "external.example -> different.example",
                sourceField: "replyTo",
                checkVersion: "checks-1.0.0",
              },
              {
                checkId: "url.lookalike_or_punycode",
                severity: "HIGH",
                explanation: "x",
                supportingValue: "xn--paypl-3ve.example",
                sourceField: "url",
                checkVersion: "checks-1.0.0",
              },
            ],
          },
        },
      });
      const withReport = await m.risk.computeRiskAssessment(userId, email.id);
      assert.notEqual(
        withReport.id,
        first.id,
        "new inputs create a new assessment",
      );
      assert.equal(
        withReport.assessment.engines.behavioral.stance,
        "MALICIOUS",
      );
      assert.equal(
        withReport.assessment.engines.indicator.detail.origin,
        "REPORT",
      );
      const unchanged = await m.prisma.analysisReport.findUnique({
        where: { id: report.id },
      });
      assert.deepEqual(
        [unchanged.finalScore, unchanged.severity, unchanged.classification],
        [100, "HIGH", "PHISHING"],
      );

      // A finished Playbook run triggers a new assessment automatically.
      const { run } = await startAuthorizedRun(m, userId, email.id, "USER", {
        engine: "AI_AGENT",
        agentProvider: "scripted",
        agentModel: "reference-policy-1",
        toolMode: "mock",
        reason: "TEST",
      });
      await m.orchestrator.drivePlaybookRun(run.id, Date.now() + 600_000, {
        executors: createAgentExecutors(
          PHISHING_PLAYBOOK.stages,
          new ScriptedAnalystProvider(),
          mockBackend(),
        ),
      });
      const latest = await m.prisma.riskAssessment.findFirst({
        where: { storedEmailId: email.id, playbookRunId: run.id },
      });
      assert(latest, "assessment stored after the investigation finished");
      assert.equal(latest.result.engines.playbook.stance, "MALICIOUS");
      // Mock (simulated) reputation never counts as confirmed malicious.
      assert.equal(
        latest.result.evidence.filter(
          (item: any) => item.class === "CONFIRMED_MALICIOUS",
        ).length,
        0,
      );
      assert(latest.result.evidence.some((item: any) => item.simulated));
      assert.equal(
        latest.verdict,
        "MALICIOUS",
        "strong suspicious evidence from all three engines",
      );
      assert.equal(
        latest.result.conflicts.filter((item: any) => !item.resolved).length,
        0,
      );
      const lookalike = latest.result.evidence.find(
        (item: any) => item.key === "url:xn--paypl-3ve.example:lookalike",
      );
      assert.deepEqual(
        [
          ...new Set(lookalike.sources.map((source: any) => source.engine)),
        ].sort(),
        ["indicator", "playbook"],
      );

      // Deleting the email removes its assessments.
      await m.prisma.storedEmail.delete({ where: { id: email.id } });
      assert.equal(
        await m.prisma.riskAssessment.count({
          where: { storedEmailId: email.id },
        }),
        0,
      );
    } finally {
      await m.prisma.user.deleteMany({
        where: { id: { in: [userId, otherId] } },
      });
    }
  },
);
