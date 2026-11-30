import "server-only";
import type { CapturedHeaders } from "../headers-core";
import { CONTENT_COLUMNS_OMIT } from "../email-content-core";
import { createHash } from "node:crypto";
import { Prisma } from "../generated/prisma/client";
import { prisma } from "../db";
import { runDeterministicChecks } from "../analysis/deterministic";
import type { EmailContentPayload } from "../email-content-core";
import {
  PHISHING_PLAYBOOK,
  verdictRelevantStageIds,
} from "../playbook/definition";
import { securityCoverage, type CoverageGap } from "../playbook/state";
import { assessRisk, type RiskInput } from "./engine";

/*
 * Loads each engine's stored results for one email (owner-checked,
 * unexpired), normalizes them, runs the deterministic Risk Engine, and
 * stores the assessment. Engine results are read, never modified.
 */

export async function loadRiskInput(
  userId: string,
  storedEmailId: string,
  /**
   * Email content, passed only by callers running inside a Deep Check of
   * this email. This module never reads content itself.
   */
  content: EmailContentPayload | null = null,
) {
  const email = await prisma.storedEmail.findFirst({
    where: { id: storedEmailId, userId, expiresAt: { gt: new Date() } },
    omit: CONTENT_COLUMNS_OMIT,
    include: {
      attachments: true,
      reports: {
        orderBy: { version: "desc" },
        take: 1,
        include: {
          evidence: true,
          findings: true,
          corrections: { where: { revertedAt: null } },
        },
      },
    },
  });
  if (!email) throw new Error("EMAIL_NOT_FOUND");
  const report = email.reports[0] ?? null;
  // Without content (outside a Deep Check) the indicator rules are
  // recomputed from metadata alone.

  // Indicator engine: the report's stored findings, or the same local checks recomputed.
  const indicator: RiskInput["indicator"] = report
    ? {
        origin: "REPORT",
        findings: report.findings.map((item) => ({
          checkId: item.checkId,
          severity: item.severity,
          supportingValue: item.supportingValue,
        })),
      }
    : {
        origin: "RECOMPUTED",
        findings: runDeterministicChecks({
          sender: email.sender,
          replyTo: email.replyTo,
          subject: email.subject,
          body: content?.plainTextBody ?? "",
          links: content?.extractedLinks ?? [],
          attachments: email.attachments.map(
            ({ fileName, mimeType, sizeBytes }) => ({
              fileName,
              mimeType,
              sizeBytes,
            }),
          ),
          headers: (email.selectedHeaders || {}) as Record<
            string,
            string | null
          >,
          rawHeaders: (email.rawHeaders ?? null) as CapturedHeaders | null,
        }).findings.map((item) => ({
          checkId: item.checkId,
          severity: item.severity,
          supportingValue: item.supportingValue,
        })),
      };

  const behavioral: RiskInput["behavioral"] = report
    ? {
        classification: report.classification,
        aiScore: report.aiScore,
        confidence: report.confidence,
        evidence: report.evidence.map((item) => ({
          source: item.source,
          label: item.label,
          exactValue: item.exactValue,
        })),
        humanReviewRecommended: report.humanReviewRecommended,
        userMarkedNotThreat: report.corrections.some(
          (item) => item.markedNotThreat,
        ),
        reportVersion: report.version,
      }
    : null;

  const run = await prisma.playbookRun.findFirst({
    where: {
      storedEmailId,
      userId,
      // A finished run, or one whose validated verdict is already published
      // (Phase 6.4: every evidence and verdict stage is complete; only the
      // documentation stage may still be running).
      OR: [
        { status: { in: ["COMPLETED", "COMPLETED_WITH_GAPS"] } },
        { verdictAt: { not: null } },
      ],
    },
    orderBy: [
      { verdictAt: { sort: "desc", nulls: "last" } },
      { createdAt: "desc" },
    ],
    include: {
      evidence: {
        select: {
          dedupKey: true,
          kind: true,
          value: true,
          observation: true,
          source: true,
          detail: true,
        },
      },
      stages: {
        select: {
          stageId: true,
          gaps: true,
          output: true,
          evidence: { select: { dedupKey: true, observation: true } },
        },
      },
    },
  });
  let playbook: RiskInput["playbook"] = null;
  if (run) {
    const coverage = securityCoverage(
      run.stages.map((stage) => ({
        stageId: stage.stageId,
        gaps: stage.gaps as CoverageGap[],
        evidence: stage.evidence,
      })),
      verdictRelevantStageIds(PHISHING_PLAYBOOK),
    );
    const verdictStage = run.stages.find(
      (stage) => stage.stageId === "verdict",
    );
    playbook = {
      runId: run.id,
      status: run.status,
      verdictPublished: run.verdictAt !== null,
      verdict: run.verdict,
      confidence: ((verdictStage?.output as { confidence?: string } | null)
        ?.confidence ?? null) as string | null,
      evidence: run.evidence.map((item) => ({
        dedupKey: item.dedupKey,
        kind: item.kind,
        value: item.value,
        observation: item.observation,
        source: item.source,
        // Mocked or simulated evidence is flagged whatever its detail says:
        // from a mock source, or from a run that used simulated tools.
        simulated:
          run.simulated ||
          /^mock[.:]/i.test(item.source) ||
          Boolean((item.detail as { simulated?: boolean } | null)?.simulated),
      })),
      securityGaps: coverage.securityGaps.map(
        (gap) => `${gap.stageId}.${gap.actionId}:${gap.reason}`,
      ),
      unknownEvidence: coverage.unknownEvidence,
      documentationGaps: coverage.documentationGaps.map(
        (gap) => `${gap.stageId}.${gap.actionId}:${gap.reason}`,
      ),
    };
  }

  const input: RiskInput = {
    behavioral,
    indicator,
    playbook,
    attachments: email.attachments.map((item) => ({
      fileName: item.fileName,
      sha256: item.sha256,
    })),
  };
  return { input, reportId: report?.id ?? null, runId: run?.id ?? null };
}

/** Computes the assessment and stores it once per distinct input. */
export async function computeRiskAssessment(
  userId: string,
  storedEmailId: string,
  content: EmailContentPayload | null = null,
) {
  const { input, reportId, runId } = await loadRiskInput(
    userId,
    storedEmailId,
    content,
  );
  const assessment = assessRisk(input);
  const inputsHash = createHash("sha256")
    .update(JSON.stringify({ version: assessment.version, input }))
    .digest("hex");
  const row = await prisma.riskAssessment.upsert({
    where: { storedEmailId_inputsHash: { storedEmailId, inputsHash } },
    update: {},
    create: {
      userId,
      storedEmailId,
      version: assessment.version,
      inputsHash,
      score: assessment.score,
      level: assessment.level,
      verdict: assessment.verdict,
      confidence: assessment.confidence.score,
      confidenceLevel: assessment.confidence.level,
      completeness: assessment.completeness.score,
      completenessLevel: assessment.completeness.level,
      analysisReportId: reportId,
      playbookRunId: runId,
      result: assessment as unknown as Prisma.InputJsonValue,
    },
  });
  return { id: row.id, createdAt: row.createdAt, assessment };
}
