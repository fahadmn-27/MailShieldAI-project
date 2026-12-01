import "server-only";
import { configuredTuning } from "./agent/tuning";
import { CONTENT_COLUMNS_OMIT } from "../email-content-core";
import { randomUUID } from "node:crypto";
import { Prisma } from "../generated/prisma/client";
import { prisma } from "../db";
import { loadRawMessage } from "../raw-message";
import { storableOutput } from "./storable";
import { markLabelPending, syncEmailLabel } from "../gmail/labels";
import { AI_NOT_APPROVED_FOR_GMAIL, aiApprovedForSource } from "../ai-gate";
import { readEmailContentForDeepCheck, hostHashesFor } from "../email-content";
import {
  SCOPE_ALLOWS,
  assertActiveDeepCheck,
  validAuthorization,
  withDeepCheck,
} from "../deep-check/authorization";
import { captureHeaders, type CapturedHeaders } from "../headers-core";
import {
  PHISHING_PLAYBOOK,
  stageByOrdinal,
  verdictRelevantStageIds,
} from "./definition";
import {
  LEASE_MS,
  MAX_STAGE_ATTEMPTS,
  STAGE_TIMEOUT_MS,
  afterFailedAttempt,
  boundJson,
  evaluateStage,
  finalRunStatus,
  guardSecurityVerdict,
  securityCoverage,
  nextRunnableStage,
  safeErrorCode,
  withTimeout,
  type CoverageGap,
  type StageStatus,
  type Verdict,
} from "./state";
import { createAgentExecutors } from "./agent/executor";
import {
  agentProviderConfigured,
  createAgentProvider,
} from "./agent/providers/config";
import {
  configuredToolMode,
  mockBackend,
  unavailableBackend,
} from "./tools/external";
import type { ActionResult } from "./state";
import { integrationConfig } from "./integrations/config";
import { computeRiskAssessment } from "../risk/service";
import { createLiveBackend } from "./integrations/live-backend";
import { dbCache, dbRateLimiter } from "./integrations/infra-db";
import {
  STAGE_EXECUTORS,
  type InvestigationContext,
  type RawLoad,
  type StageExecutor,
} from "./stages";

/*
 * Persistent, resumable Playbook orchestration.
 *
 * - One active run per email (unique activeKey); starting again returns it.
 * - A worker must hold the run's lease; every write re-checks the lease
 *   (fencing), so a stalled worker can never overwrite a newer one.
 * - Stages run strictly in order; completed stages are never re-executed.
 * - Attempts are counted before execution, so crashes cannot loop forever.
 * - Every transition is written to the append-only PlaybookEvent trail.
 */

const PLAYBOOK = PHISHING_PLAYBOOK;
const ACTIVE_RUN_LIMIT_PER_USER = 5;
type Tx = Prisma.TransactionClient;
type Actor = "SYSTEM" | "USER" | "AGENT" | "TOOL";

export function playbookEnabled() {
  return process.env.PLAYBOOK_ENABLED === "true";
}

function event(
  tx: Tx,
  runId: string,
  type: string,
  actor: Actor,
  detail: Record<string, unknown> = {},
  stageRunId?: string,
) {
  return tx.playbookEvent.create({
    data: {
      runId,
      stageRunId,
      type,
      actor,
      detail: boundJson(detail) as Prisma.InputJsonValue,
    },
  });
}

class LeaseLostError extends Error {
  constructor() {
    super("PLAYBOOK_LEASE_LOST");
  }
}

/** Fencing: the write succeeds only while this worker still owns the lease. */
async function assertLease(tx: Tx, runId: string, workerId: string, now: Date) {
  const owned = await tx.playbookRun.count({
    where: { id: runId, leaseOwner: workerId, leaseUntil: { gt: now } },
  });
  if (!owned) throw new LeaseLostError();
}

export type EngineChoice = {
  engine: "AI_AGENT" | "LOCAL_COLLECTORS";
  agentProvider: string | null;
  agentModel: string | null;
  toolMode: "unavailable" | "mock" | "live";
  reason: string;
};

function startOfUtcDay(now = new Date()) {
  return new Date(
    Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()),
  );
}

/**
 * The AI agent sends email content to the configured model provider, so it
 * runs only when a provider is configured AND the user enabled AI analysis
 * (the existing consent). Otherwise the run uses local collectors only.
 */
async function chooseEngine(
  userId: string,
  source: string | null = null,
): Promise<EngineChoice> {
  const toolMode = configuredToolMode();
  if (!agentProviderConfigured())
    return {
      engine: "LOCAL_COLLECTORS",
      agentProvider: null,
      agentModel: null,
      toolMode,
      reason: "AGENT_NOT_CONFIGURED",
    };
  const user = await prisma.user.findUnique({
    where: { id: userId },
    select: { analysisEnabled: true },
  });
  if (!user?.analysisEnabled)
    return {
      engine: "LOCAL_COLLECTORS",
      agentProvider: null,
      agentModel: null,
      toolMode,
      reason: "ANALYSIS_CONSENT_REQUIRED",
    };
  const limit = Math.max(
    1,
    Math.min(200, Number(process.env.PLAYBOOK_AGENT_DAILY_LIMIT || 20) || 20),
  );
  const today = await prisma.playbookRun.count({
    where: { userId, engine: "AI_AGENT", createdAt: { gte: startOfUtcDay() } },
  });
  if (today >= limit) throw new Error("PLAYBOOK_DAILY_LIMIT_REACHED");
  const provider = createAgentProvider();
  // Phase 6.5: Gmail Add-on content goes only to approved AI providers.
  if (!aiApprovedForSource(source, provider.provider))
    return {
      engine: "LOCAL_COLLECTORS",
      agentProvider: null,
      agentModel: null,
      toolMode,
      reason: AI_NOT_APPROVED_FOR_GMAIL,
    };
  return {
    engine: "AI_AGENT",
    agentProvider: provider.provider,
    agentModel: provider.model,
    toolMode,
    reason: "AGENT_ENABLED",
  };
}

export async function startPlaybookRun(
  userId: string,
  storedEmailId: string,
  trigger: "USER" = "USER",
  /** Tests only: fix the engine instead of reading configuration. */
  engineOverride?: EngineChoice,
  /**
   * The user's Deep Check authorization for this email (Phase 6.1). A run
   * never starts without one. Its per-check consent for sending more than an
   * indicator to a third party becomes the run's consent snapshot.
   */
  submission: { authorizationId?: string | null } = {},
) {
  const email = await prisma.storedEmail.findFirst({
    where: { id: storedEmailId, userId, expiresAt: { gt: new Date() } },
    select: { id: true, source: true },
  });
  if (!email) throw new Error("EMAIL_NOT_FOUND");
  const authorization = await validAuthorization(submission.authorizationId, {
    userId,
    emailId: storedEmailId,
  });
  if (!authorization) throw new Error("DEEP_CHECK_AUTHORIZATION_REQUIRED");
  if (
    !(SCOPE_ALLOWS.playbook as readonly string[]).includes(authorization.scope)
  )
    throw new Error("DEEP_CHECK_AUTHORIZATION_USED");
  // One authorization starts at most one investigation. Asking again while
  // that run is active returns it; after it ends, a new request is needed.
  const prior = await prisma.playbookRun.findUnique({
    where: { deepCheckAuthorizationId: authorization.id },
  });
  if (prior) {
    if (prior.activeKey) return { run: prior, created: false };
    throw new Error("DEEP_CHECK_AUTHORIZATION_USED");
  }
  const choice = engineOverride ?? (await chooseEngine(userId, email.source));
  const consentUser = await prisma.user.findUnique({
    where: { id: userId },
    select: { threatIntelLookupsEnabled: true },
  });
  const consent = {
    allowThreatIntelLookups: Boolean(consentUser?.threatIntelLookupsEnabled),
    allowUrlSubmission: authorization.allowUrlSubmission,
    allowFileUpload: authorization.allowFileUpload,
  };
  try {
    return await prisma.$transaction(async (tx) => {
      const existing = await tx.playbookRun.findUnique({
        where: { activeKey: storedEmailId },
      });
      if (existing) {
        if (existing.userId !== userId) throw new Error("EMAIL_NOT_FOUND");
        return { run: existing, created: false };
      }
      const active = await tx.playbookRun.count({
        where: { userId, activeKey: { not: null } },
      });
      if (active >= ACTIVE_RUN_LIMIT_PER_USER)
        throw new Error("PLAYBOOK_ACTIVE_LIMIT_REACHED");
      const run = await tx.playbookRun.create({
        data: {
          userId,
          storedEmailId,
          playbookId: PLAYBOOK.id,
          playbookVersion: PLAYBOOK.version,
          activeKey: storedEmailId,
          trigger,
          engine: choice.engine,
          agentProvider: choice.agentProvider,
          agentModel: choice.agentModel,
          toolMode: choice.toolMode,
          ...consent,
          deepCheckAuthorizationId: authorization.id,
          stages: {
            create: PLAYBOOK.stages.map((stage) => ({
              stageId: stage.id,
              ordinal: stage.ordinal,
              maxAttempts: MAX_STAGE_ATTEMPTS,
            })),
          },
        },
      });
      await event(
        tx,
        run.id,
        "RUN_CREATED",
        trigger === "USER" ? "USER" : "SYSTEM",
        {
          playbookId: PLAYBOOK.id,
          playbookVersion: PLAYBOOK.version,
          stages: PLAYBOOK.stages.map((stage) => stage.id),
          engine: choice.engine,
          engineReason: choice.reason,
          agentProvider: choice.agentProvider,
          agentModel: choice.agentModel,
          toolMode: choice.toolMode,
          consent,
          deepCheckAuthorizationId: authorization.id,
        },
      );
      return { run, created: true };
    });
  } catch (error) {
    // A concurrent start for the same email lost the unique activeKey race.
    if (
      error instanceof Prisma.PrismaClientKnownRequestError &&
      error.code === "P2002"
    ) {
      const existing = await prisma.playbookRun.findFirst({
        where: { activeKey: storedEmailId, userId },
      });
      if (existing) return { run: existing, created: false };
    }
    throw error;
  }
}

async function acquireLease(runId: string, workerId: string, now: Date) {
  const acquired = await prisma.playbookRun.updateMany({
    where: {
      id: runId,
      status: { in: ["QUEUED", "RUNNING", "WAITING"] },
      nextRunAt: { lte: now },
      OR: [{ leaseUntil: null }, { leaseUntil: { lte: now } }],
    },
    data: {
      leaseOwner: workerId,
      leaseUntil: new Date(now.getTime() + LEASE_MS),
    },
  });
  return acquired.count === 1;
}

async function releaseLease(runId: string, workerId: string) {
  await prisma.playbookRun.updateMany({
    where: { id: runId, leaseOwner: workerId },
    data: { leaseOwner: null, leaseUntil: null },
  });
}

async function buildContext(run: {
  id: string;
  userId: string;
  storedEmailId: string;
}): Promise<InvestigationContext> {
  const email = await prisma.storedEmail.findFirst({
    where: {
      id: run.storedEmailId,
      userId: run.userId,
      expiresAt: { gt: new Date() },
    },
    omit: CONTENT_COLUMNS_OMIT,
    include: { attachments: true },
  });
  if (!email) throw new Error("EMAIL_NOT_FOUND");
  // Content is read only inside this run's Deep Check (checked again here).
  const content = await readEmailContentForDeepCheck(
    run.userId,
    run.storedEmailId,
  );
  // Re-checked before every model call inside the stage.
  const assertActive = async () => {
    await assertActiveDeepCheck(run.userId, run.storedEmailId, "agent.model");
  };
  const done = await prisma.playbookStageRun.findMany({
    where: {
      runId: run.id,
      status: { in: ["COMPLETED", "COMPLETED_WITH_GAPS"] },
    },
    orderBy: { ordinal: "asc" },
    include: {
      evidence: {
        select: {
          kind: true,
          dedupKey: true,
          value: true,
          observation: true,
          source: true,
          detail: true,
        },
      },
    },
  });
  let raw: Promise<RawLoad> | null = null;
  const loadRaw = () =>
    (raw ??= (async (): Promise<RawLoad> => {
      const result = await loadRawMessage(run.userId, run.storedEmailId);
      if (!result.available) return result;
      let headers: CapturedHeaders | null = null;
      try {
        const { default: PostalMime } = await import("postal-mime");
        const parsed = await PostalMime.parse(result.bytes, {
          maxNestingDepth: 40,
        });
        headers = captureHeaders(
          parsed.headers.map((item) => ({
            name: item.originalKey || item.key,
            value: item.value,
          })),
        );
      } catch {
        headers = null;
      }
      return {
        available: true,
        source: result.source,
        sha256: result.sha256,
        headers,
        bytes: result.bytes,
      };
    })());
  // Attachment bytes come from the original message (EML upload or Gmail
  // raw), kept in memory only, never written to disk or shown to the model.
  let parsedAttachments: Promise<
    { content: Buffer; filename: string | null }[] | null
  > | null = null;
  const loadAttachment = async (index: number) => {
    const target = email.attachments[index];
    if (!target) return null;
    parsedAttachments ??= (async () => {
      const raw = await loadRaw();
      if (!raw.available || !raw.bytes) return null;
      const { default: PostalMime } = await import("postal-mime");
      const parsed = await PostalMime.parse(raw.bytes, { maxNestingDepth: 40 });
      return parsed.attachments.map((item) => ({
        content:
          typeof item.content === "string"
            ? Buffer.from(item.content)
            : Buffer.from(item.content as ArrayBuffer),
        filename: item.filename ?? null,
      }));
    })().catch(() => null);
    const all = await parsedAttachments;
    if (!all) return null;
    const { hashAttachment } = await import("../attachment-hash");
    const match =
      (target.sha256 &&
        all.find(
          (item) => hashAttachment(item.content).sha256 === target.sha256,
        )) ||
      (!target.sha256 &&
        all.find((item) => item.filename === target.fileName)) ||
      null;
    return match ? match.content : null;
  };
  return {
    playbook: PLAYBOOK,
    email: {
      id: email.id,
      source: email.source,
      sender: email.sender,
      replyTo: email.replyTo,
      recipients: email.recipients,
      subject: email.subject,
      receivedAt: email.receivedAt,
      plainTextBody:
        content?.plainTextBody ??
        "[Email content is not available: it was not fetched for this Deep Check.]",
      links: content?.extractedLinks ?? [],
      attachments: email.attachments.map((item) => ({
        fileName: item.fileName,
        mimeType: item.mimeType,
        sizeBytes: item.sizeBytes,
        sha256: item.sha256,
        md5: item.md5,
        gmailAttachmentId: item.gmailAttachmentId,
      })),
      selectedHeaders: (email.selectedHeaders || {}) as Record<
        string,
        string | null
      >,
      rawHeaders: (email.rawHeaders as CapturedHeaders | null) ?? null,
    },
    loadRaw,
    loadAttachment,
    assertActive,
    priorStages: done.map((stage) => ({
      stageId: stage.stageId,
      status: stage.status,
      output: stage.output,
      gaps: stage.gaps as CoverageGap[],
      actions: stage.actions as unknown as ActionResult[],
      evidence: stage.evidence.map(({ detail, ...item }) => ({
        ...item,
        simulated: Boolean(
          (detail as { simulated?: boolean } | null)?.simulated,
        ),
      })),
    })),
    findSimilarMessages: (keys) =>
      findSimilarMessages(run.userId, run.storedEmailId, keys),
  };
}

/** Searches only this user's unexpired emails; parameters are bound, never interpolated. */
async function findSimilarMessages(
  userId: string,
  excludeId: string,
  keys: { senderDomain: string | null; urlHosts: string[]; sha256: string[] },
) {
  const now = new Date();
  const matches = new Map<
    string,
    { id: string; subject: string | null; matchedOn: string[] }
  >();
  const add = (
    rows: { id: string; subject: string | null }[],
    label: string,
  ) => {
    for (const row of rows) {
      const entry = matches.get(row.id) ?? {
        id: row.id,
        subject: row.subject,
        matchedOn: [],
      };
      if (!entry.matchedOn.includes(label)) entry.matchedOn.push(label);
      matches.set(row.id, entry);
    }
  };
  const base = { userId, id: { not: excludeId }, expiresAt: { gt: now } };
  if (keys.senderDomain)
    add(
      await prisma.storedEmail.findMany({
        where: {
          ...base,
          sender: { contains: `@${keys.senderDomain}`, mode: "insensitive" },
        },
        select: { id: true, subject: true },
        take: 20,
      }),
      `sender_domain:${keys.senderDomain}`,
    );
  if (keys.sha256.length)
    add(
      await prisma.storedEmail.findMany({
        where: {
          ...base,
          attachments: { some: { sha256: { in: keys.sha256 } } },
        },
        select: { id: true, subject: true },
        take: 20,
      }),
      "attachment_hash",
    );
  // Link hosts are compared as keyed hashes; no other email's content is read.
  const hosts = keys.urlHosts.slice(0, 10);
  const hashes = hostHashesFor(userId, hosts);
  for (const [index, host] of hosts.entries())
    add(
      await prisma.storedEmail.findMany({
        where: {
          ...base,
          content: { linkHostHashes: { has: hashes[index] } },
        },
        select: { id: true, subject: true },
        take: 20,
      }),
      `url_host:${host}`,
    );
  return [...matches.values()].slice(0, 25);
}

export type AdvanceResult =
  | { state: "NOT_DUE" }
  | { state: "STAGE_DONE"; stageId: string; status: StageStatus }
  | { state: "RETRY_SCHEDULED"; stageId: string; errorCode: string }
  | { state: "RUN_FINISHED"; status: string }
  | { state: "RUN_FAILED"; errorCode: string };

/**
 * Advances one run by exactly one stage. Safe to call concurrently and
 * repeatedly: only the lease holder runs, and only the next stage in order.
 */
export async function advancePlaybookRun(
  runId: string,
  options: { executors?: Record<string, StageExecutor>; now?: () => Date } = {},
): Promise<AdvanceResult> {
  // Every stage runs inside the run's Deep Check authorization, including
  // stages resumed later by the maintenance worker. A run whose authorization
  // is missing, expired, or revoked stops instead of reading content.
  const owner = await prisma.playbookRun.findUnique({
    where: { id: runId },
    select: {
      userId: true,
      storedEmailId: true,
      deepCheckAuthorizationId: true,
    },
  });
  if (!owner) return { state: "NOT_DUE" };
  const expected = { userId: owner.userId, emailId: owner.storedEmailId };
  if (!(await validAuthorization(owner.deepCheckAuthorizationId, expected)))
    return advanceLocked(runId, options, "DEEP_CHECK_AUTHORIZATION_REQUIRED");
  return withDeepCheck(owner.deepCheckAuthorizationId, expected, () =>
    advanceLocked(runId, options, null),
  );
}

async function advanceLocked(
  runId: string,
  options: { executors?: Record<string, StageExecutor>; now?: () => Date },
  blocked: string | null,
): Promise<AdvanceResult> {
  const clock = options.now ?? (() => new Date());
  const workerId = randomUUID();
  if (!(await acquireLease(runId, workerId, clock())))
    return { state: "NOT_DUE" };
  try {
    const run = await prisma.playbookRun.findUniqueOrThrow({
      where: { id: runId },
      include: { stages: { orderBy: { ordinal: "asc" } } },
    });
    if (blocked) return await failRun(run.id, workerId, blocked, clock());

    let next;
    try {
      next = nextRunnableStage(run.stages);
    } catch (error) {
      return await failRun(run.id, workerId, safeErrorCode(error), clock());
    }
    if (!next) return await finishRun(run.id, workerId, clock());

    const definition = stageByOrdinal(PLAYBOOK, next.ordinal);
    // Consent is re-read before every stage: withdrawing AI consent stops an
    // agent run before its next model call, and withdrawing lookup consent
    // stops reputation lookups from the next stage on. The run's snapshot
    // can only narrow what the current settings allow, never widen it.
    const current = await prisma.user.findUnique({
      where: { id: run.userId },
      select: { analysisEnabled: true, threatIntelLookupsEnabled: true },
    });
    if (run.engine === "AI_AGENT" && !current?.analysisEnabled)
      return await failRun(
        run.id,
        workerId,
        "ANALYSIS_CONSENT_WITHDRAWN",
        clock(),
      );
    const executors =
      options.executors ??
      executorsFor({
        ...run,
        allowThreatIntelLookups:
          run.allowThreatIntelLookups &&
          Boolean(current?.threatIntelLookupsEnabled),
      });
    const executor = executors[definition.id];
    if (!executor)
      return await failRun(
        run.id,
        workerId,
        "PLAYBOOK_EXECUTOR_MISSING",
        clock(),
      );

    if (
      next.status === "WAITING_RETRY" &&
      next.nextAttemptAt &&
      next.nextAttemptAt > clock()
    ) {
      await prisma.playbookRun.updateMany({
        where: { id: run.id, leaseOwner: workerId },
        data: { status: "WAITING", nextRunAt: next.nextAttemptAt },
      });
      return { state: "NOT_DUE" };
    }

    // A stage interrupted repeatedly (e.g. a crashing worker) has used its attempts.
    if (next.attempts >= next.maxAttempts)
      return await failStage(
        run.id,
        next.id,
        definition.id,
        workerId,
        "STAGE_ATTEMPTS_EXHAUSTED",
        next.attempts,
        next.maxAttempts,
        clock(),
      );

    // Count the attempt before executing, so a crash still consumes it.
    const recovered = next.status === "RUNNING";
    const attempt = next.attempts + 1;
    await prisma.$transaction(async (tx) => {
      await assertLease(tx, run.id, workerId, clock());
      await tx.playbookStageRun.update({
        where: { id: next.id },
        data: {
          status: "RUNNING",
          attempts: attempt,
          startedAt: next.startedAt ?? clock(),
          errorCode: null,
        },
      });
      await tx.playbookRun.update({
        where: { id: run.id },
        data: {
          status: "RUNNING",
          currentOrdinal: next.ordinal,
          startedAt: run.startedAt ?? clock(),
        },
      });
      if (recovered)
        await event(
          tx,
          run.id,
          "STAGE_RECOVERED",
          "SYSTEM",
          { stageId: definition.id, previousAttempts: next.attempts },
          next.id,
        );
      await event(
        tx,
        run.id,
        "STAGE_STARTED",
        "SYSTEM",
        { stageId: definition.id, attempt },
        next.id,
      );
    });

    let result;
    const liveEvents: Promise<unknown>[] = [];
    try {
      const context = await buildContext(run);
      // Agent reasoning and tool calls are appended to the audit trail as
      // they happen, so progress is visible while a stage runs.
      context.recordEvent = (type, actor, detail) => {
        liveEvents.push(
          prisma.playbookEvent
            .create({
              data: {
                runId: run.id,
                stageRunId: next.id,
                type,
                actor,
                detail: boundJson(
                  { ...detail, attempt },
                  16 * 1024,
                ) as Prisma.InputJsonValue,
              },
            })
            .catch(() => null),
        );
      };
      result = await withTimeout(executor(context), STAGE_TIMEOUT_MS);
      await Promise.all(liveEvents);
    } catch (error) {
      await Promise.all(liveEvents);
      return await failStage(
        run.id,
        next.id,
        definition.id,
        workerId,
        safeErrorCode(error),
        attempt,
        next.maxAttempts,
        clock(),
      );
    }

    const evaluation = evaluateStage(definition, result);
    await prisma.$transaction(async (tx) => {
      await assertLease(tx, run.id, workerId, clock());
      await tx.playbookEvidence.deleteMany({ where: { stageRunId: next.id } });
      if (result.evidence.length)
        await tx.playbookEvidence.createMany({
          data: result.evidence.slice(0, 500).map((item) => ({
            runId: run.id,
            stageRunId: next.id,
            stageId: definition.id,
            actionId: item.actionId,
            kind: item.kind,
            dedupKey: item.dedupKey.slice(0, 500),
            value: item.value.slice(0, 2000),
            observation: item.observation,
            source: item.source,
            detail:
              item.detail === undefined
                ? undefined
                : (boundJson(item.detail, 8 * 1024) as Prisma.InputJsonValue),
          })),
        });
      await tx.playbookStageRun.update({
        where: { id: next.id },
        data: {
          status: evaluation.status,
          completedAt: clock(),
          nextAttemptAt: null,
          actions: boundJson(evaluation.actions) as Prisma.InputJsonValue,
          gaps: evaluation.gaps as unknown as Prisma.InputJsonValue,
          output: boundJson(
            storableOutput(result.output),
          ) as Prisma.InputJsonValue,
        },
      });
      for (const action of evaluation.actions)
        await event(
          tx,
          run.id,
          "ACTION_RECORDED",
          "SYSTEM",
          {
            stageId: definition.id,
            actionId: action.actionId,
            outcome: action.outcome,
            reason: action.reason ?? null,
            summary: action.summary,
            tools: action.tools ?? [],
          },
          next.id,
        );
      for (const violation of evaluation.violations)
        await event(
          tx,
          run.id,
          "COMPLETION_RULE_ENFORCED",
          "SYSTEM",
          { stageId: definition.id, violation },
          next.id,
        );
      await event(
        tx,
        run.id,
        "STAGE_COMPLETED",
        "SYSTEM",
        {
          stageId: definition.id,
          status: evaluation.status,
          evidenceCount: result.evidence.length,
          mandatoryGaps: evaluation.gaps.filter((gap) => gap.mandatory).length,
          nextStage: definition.nextStage,
        },
        next.id,
      );
      await tx.playbookRun.update({
        where: { id: run.id },
        data: {
          status: "RUNNING",
          currentOrdinal: Math.min(next.ordinal + 1, PLAYBOOK.stages.length),
          nextRunAt: clock(),
          mandatoryGapCount: {
            increment: evaluation.gaps.filter((gap) => gap.mandatory).length,
          },
          optionalGapCount: {
            increment: evaluation.gaps.filter((gap) => !gap.mandatory).length,
          },
          ...usageUpdate(result.output),
        },
      });
    });
    // Phase 6.4: the validated verdict is published as soon as the verdict
    // stage completes; the documentation stage finishes separately and
    // cannot change it (only evidence and verdict stages decide it).
    if (definition.id === "verdict") {
      const { proposed, coverage, verdict } = await validatedVerdict(run.id);
      const published = await prisma.$transaction(async (tx) => {
        await assertLease(tx, run.id, workerId, clock());
        await tx.playbookRun.update({
          where: { id: run.id },
          data: { verdict, verdictAt: clock() },
        });
        await event(tx, run.id, "VERDICT_AVAILABLE", "SYSTEM", {
          proposed,
          verdict,
          securityGapCount: coverage.securityGaps.length,
          unknownSecurityEvidence: coverage.unknownEvidence.slice(0, 50),
          documentationPending: true,
        });
        return true;
      });
      if (published) await publishDeepCheckResult(run.id);
    }
    return {
      state: "STAGE_DONE",
      stageId: definition.id,
      status: evaluation.status,
    };
  } catch (error) {
    if (error instanceof LeaseLostError) return { state: "NOT_DUE" };
    throw error;
  } finally {
    await releaseLease(runId, workerId);
  }
}

async function failStage(
  runId: string,
  stageRunId: string,
  stageId: string,
  workerId: string,
  errorCode: string,
  attempts: number,
  maxAttempts: number,
  now: Date,
): Promise<AdvanceResult> {
  const decision = afterFailedAttempt(attempts, maxAttempts, now);
  await prisma.$transaction(async (tx) => {
    await assertLease(tx, runId, workerId, now);
    await tx.playbookStageRun.update({
      where: { id: stageRunId },
      data: {
        status: decision.status,
        errorCode,
        nextAttemptAt: decision.nextAttemptAt,
      },
    });
    if (decision.status === "WAITING_RETRY") {
      await tx.playbookRun.update({
        where: { id: runId },
        data: { status: "WAITING", nextRunAt: decision.nextAttemptAt! },
      });
      await event(
        tx,
        runId,
        "STAGE_RETRY_SCHEDULED",
        "SYSTEM",
        { stageId, errorCode, attempts, nextAttemptAt: decision.nextAttemptAt },
        stageRunId,
      );
    } else {
      await event(
        tx,
        runId,
        "STAGE_FAILED",
        "SYSTEM",
        { stageId, errorCode, attempts },
        stageRunId,
      );
    }
  });
  if (decision.status === "FAILED")
    return failRun(runId, workerId, errorCode, now);
  return { state: "RETRY_SCHEDULED", stageId, errorCode };
}

/** A failed mandatory stage fails the run. The verdict is INCOMPLETE, never safe. */
async function failRun(
  runId: string,
  workerId: string,
  errorCode: string,
  now: Date,
): Promise<AdvanceResult> {
  // A verdict already validated and published (all evidence and verdict
  // stages complete) stands when a later documentation stage fails.
  const published = await prisma.playbookRun.findUnique({
    where: { id: runId },
    select: { verdict: true, verdictAt: true },
  });
  const verdict =
    published?.verdictAt && published.verdict
      ? published.verdict
      : "INCOMPLETE";
  await prisma.$transaction(async (tx) => {
    await assertLease(tx, runId, workerId, now);
    await tx.playbookRun.update({
      where: { id: runId },
      data: {
        status: "FAILED",
        activeKey: null,
        errorCode,
        verdict,
        completedAt: now,
      },
    });
    await event(tx, runId, "RUN_FAILED", "SYSTEM", {
      errorCode,
      verdict,
      ...(verdict !== "INCOMPLETE"
        ? { verdictKeptFrom: "VERDICT_AVAILABLE" }
        : {}),
    });
  });
  return { state: "RUN_FAILED", errorCode };
}

/**
 * The validated verdict: the agent's (or collectors') classification after
 * the backend guard. Only evidence and verdict stages decide whether BENIGN
 * is justified; post-verdict documentation gaps are reported separately, so
 * the result is the same whether or not documentation has finished.
 */
async function validatedVerdict(runId: string) {
  const stages = await prisma.playbookStageRun.findMany({
    where: { runId },
    orderBy: { ordinal: "asc" },
    include: { evidence: { select: { dedupKey: true, observation: true } } },
  });
  const verdictStage = stages.find((stage) => stage.stageId === "verdict");
  const proposed = ((
    verdictStage?.output as { classification?: Verdict } | null
  )?.classification ?? "UNDETERMINED") as Verdict;
  const coverage = securityCoverage(
    stages.map((stage) => ({
      stageId: stage.stageId,
      gaps: stage.gaps as CoverageGap[],
      evidence: stage.evidence,
    })),
    verdictRelevantStageIds(PLAYBOOK),
  );
  return {
    stages,
    proposed,
    coverage,
    verdict: guardSecurityVerdict(proposed, coverage),
  };
}

/** Updates the unified risk assessment and the Gmail label for a run's email. Never throws. */
async function publishDeepCheckResult(runId: string) {
  const owner = await prisma.playbookRun
    .findUnique({
      where: { id: runId },
      select: { userId: true, storedEmailId: true },
    })
    .catch(() => null);
  if (!owner) return;
  try {
    await computeRiskAssessment(
      owner.userId,
      owner.storedEmailId,
      await readEmailContentForDeepCheck(owner.userId, owner.storedEmailId),
    );
  } catch {
    console.error("Risk assessment could not be computed", { runId });
  }
  try {
    await markLabelPending(owner.storedEmailId);
    await syncEmailLabel(owner.userId, owner.storedEmailId);
  } catch {
    /* retried by the scheduler */
  }
}

async function finishRun(
  runId: string,
  workerId: string,
  now: Date,
): Promise<AdvanceResult> {
  const { stages, proposed, coverage, verdict } = await validatedVerdict(runId);
  const status = finalRunStatus(stages);
  const gaps = stages.flatMap((stage) => stage.gaps as CoverageGap[]);
  const mandatoryGapCount = gaps.filter((gap) => gap.mandatory).length;
  const coverageDetail = {
    mandatoryGapCount,
    securityGapCount: coverage.securityGaps.length,
    unknownSecurityEvidence: coverage.unknownEvidence.slice(0, 50),
    documentationGapCount: coverage.documentationGaps.length,
  };
  await prisma.$transaction(async (tx) => {
    await assertLease(tx, runId, workerId, now);
    await tx.playbookRun.update({
      where: { id: runId },
      data: {
        status,
        verdict,
        activeKey: null,
        completedAt: now,
        verdictAt:
          (
            await tx.playbookRun.findUnique({
              where: { id: runId },
              select: { verdictAt: true },
            })
          )?.verdictAt ?? now,
        mandatoryGapCount,
        optionalGapCount: gaps.length - mandatoryGapCount,
      },
    });
    if (verdict !== proposed)
      await event(tx, runId, "VERDICT_GUARDED", "SYSTEM", {
        proposed,
        verdict,
        ...coverageDetail,
      });
    await event(tx, runId, "RUN_COMPLETED", "SYSTEM", {
      status,
      verdict,
      ...coverageDetail,
    });
  });
  // Correlate the finished investigation with the other engines and update
  // the Gmail label. A failure here never affects the investigation result.
  await publishDeepCheckResult(runId);
  return { state: "RUN_FINISHED", status };
}

/** Drives one run until it finishes, waits, or the deadline passes. */
export async function drivePlaybookRun(
  runId: string,
  deadline: number,
  options?: Parameters<typeof advancePlaybookRun>[1],
) {
  let last: AdvanceResult = { state: "NOT_DUE" };
  // Start a stage only if it can finish before the deadline; otherwise the
  // maintenance worker picks the run up later.
  while (Date.now() + STAGE_TIMEOUT_MS + 10_000 < deadline) {
    last = await advancePlaybookRun(runId, options);
    if (last.state !== "STAGE_DONE") break;
  }
  return last;
}

/** Worker entry point: resumes due, waiting, and interrupted runs (expired leases). */
export async function processDuePlaybookRuns(options: {
  limit?: number;
  deadline: number;
}) {
  const now = new Date();
  const due = await prisma.playbookRun.findMany({
    where: {
      status: { in: ["QUEUED", "RUNNING", "WAITING"] },
      nextRunAt: { lte: now },
      OR: [{ leaseUntil: null }, { leaseUntil: { lte: now } }],
    },
    select: { id: true },
    orderBy: { nextRunAt: "asc" },
    take: options.limit ?? 10,
  });
  const results: { runId: string; state: string }[] = [];
  for (const run of due) {
    if (Date.now() >= options.deadline) break;
    try {
      const result = await drivePlaybookRun(run.id, options.deadline);
      results.push({ runId: run.id, state: result.state });
    } catch {
      results.push({ runId: run.id, state: "ERROR" });
    }
  }
  return results;
}

/**
 * Resumes a failed run from its failed stage. Completed stages and their
 * evidence are kept and are not re-executed.
 */
export async function retryPlaybookRun(userId: string, runId: string) {
  return prisma.$transaction(async (tx) => {
    const run = await tx.playbookRun.findFirst({
      where: { id: runId, userId },
      include: { stages: true },
    });
    if (!run) throw new Error("PLAYBOOK_RUN_NOT_FOUND");
    if (run.status !== "FAILED") throw new Error("PLAYBOOK_RUN_NOT_RETRYABLE");
    const email = await tx.storedEmail.count({
      where: { id: run.storedEmailId, userId, expiresAt: { gt: new Date() } },
    });
    if (!email) throw new Error("EMAIL_NOT_FOUND");
    const failed = run.stages.filter(
      (stage) => stage.status === "FAILED" || stage.status === "RUNNING",
    );
    await tx.playbookStageRun.updateMany({
      where: { id: { in: failed.map((stage) => stage.id) } },
      data: {
        status: "PENDING",
        attempts: 0,
        errorCode: null,
        nextAttemptAt: null,
      },
    });
    await tx.playbookRun.update({
      where: { id: run.id },
      data: {
        status: "QUEUED",
        activeKey: run.storedEmailId,
        errorCode: null,
        verdict: null,
        completedAt: null,
        nextRunAt: new Date(),
      },
    });
    await event(tx, run.id, "RUN_RETRY_REQUESTED", "USER", {
      resetStages: failed.map((stage) => stage.stageId),
      keptStages: run.stages
        .filter(
          (stage) =>
            stage.status === "COMPLETED" ||
            stage.status === "COMPLETED_WITH_GAPS",
        )
        .map((stage) => stage.stageId),
    });
    return run.id;
  });
}

export async function cancelPlaybookRun(userId: string, runId: string) {
  return prisma.$transaction(async (tx) => {
    const run = await tx.playbookRun.findFirst({
      where: { id: runId, userId },
    });
    if (!run) throw new Error("PLAYBOOK_RUN_NOT_FOUND");
    if (!["QUEUED", "RUNNING", "WAITING"].includes(run.status))
      throw new Error("PLAYBOOK_RUN_NOT_ACTIVE");
    await tx.playbookStageRun.updateMany({
      where: { runId, status: { notIn: ["COMPLETED", "COMPLETED_WITH_GAPS"] } },
      data: { status: "CANCELLED" },
    });
    await tx.playbookRun.update({
      where: { id: runId },
      data: {
        status: "CANCELLED",
        activeKey: null,
        leaseOwner: null,
        leaseUntil: null,
        completedAt: new Date(),
        verdict: "INCOMPLETE",
      },
    });
    await event(tx, runId, "RUN_CANCELLED", "USER", {});
    return runId;
  });
}

/** Owner-only view of a run with its stages, evidence, and audit trail. */
type StageUsage = {
  usage?: {
    inputTokens?: number;
    outputTokens?: number;
    estimatedCostMicros?: number | null;
  };
  simulatedToolResults?: boolean;
};

function usageUpdate(output: Record<string, unknown>) {
  const { usage, simulatedToolResults } = output as StageUsage;
  return {
    inputTokens: {
      increment: Math.max(0, Math.round(usage?.inputTokens ?? 0)),
    },
    outputTokens: {
      increment: Math.max(0, Math.round(usage?.outputTokens ?? 0)),
    },
    estimatedCostMicros: {
      increment: Math.max(0, Math.round(usage?.estimatedCostMicros ?? 0)),
    },
    ...(simulatedToolResults ? { simulated: true } : {}),
  };
}

/** Executors for a run: the AI agent for AI_AGENT runs, local collectors otherwise. */
function executorsFor(run: {
  userId: string;
  engine: string;
  toolMode: string;
  allowThreatIntelLookups: boolean;
  allowUrlSubmission: boolean;
  allowFileUpload: boolean;
}): Record<string, StageExecutor> {
  if (run.engine !== "AI_AGENT") return STAGE_EXECUTORS;
  const backend =
    run.toolMode === "mock" && process.env.NODE_ENV !== "production"
      ? mockBackend()
      : run.toolMode === "live"
        ? createLiveBackend({
            config: integrationConfig(),
            cache: dbCache,
            limiter: dbRateLimiter,
            userId: run.userId,
            consent: {
              lookups: run.allowThreatIntelLookups,
              urlSubmission: run.allowUrlSubmission,
              fileUpload: run.allowFileUpload,
            },
          })
        : unavailableBackend;
  try {
    return createAgentExecutors(
      PLAYBOOK.stages,
      createAgentProvider(),
      backend,
      {
        urlSubmission: run.allowUrlSubmission,
        fileUpload: run.allowFileUpload,
      },
      // Phase 6.4 optimizations; PLAYBOOK_AGENT_TUNING=baseline restores the
      // previous behaviour.
      configuredTuning(),
    );
  } catch {
    // Provider configuration was removed after the run started: the stage
    // fails and retries, and the run ends INCOMPLETE rather than guessing.
    const missing: StageExecutor = async () => {
      throw new Error("AGENT_NOT_CONFIGURED");
    };
    return Object.fromEntries(
      PLAYBOOK.stages.map((stage) => [stage.id, missing]),
    );
  }
}

const RUN_VIEW_SELECT = {
  id: true,
  storedEmailId: true,
  playbookId: true,
  playbookVersion: true,
  status: true,
  verdict: true,
  currentOrdinal: true,
  mandatoryGapCount: true,
  optionalGapCount: true,
  errorCode: true,
  trigger: true,
  engine: true,
  agentProvider: true,
  agentModel: true,
  toolMode: true,
  allowThreatIntelLookups: true,
  allowUrlSubmission: true,
  allowFileUpload: true,
  simulated: true,
  inputTokens: true,
  outputTokens: true,
  estimatedCostMicros: true,
  createdAt: true,
  startedAt: true,
  completedAt: true,
  stages: {
    orderBy: { ordinal: "asc" },
    select: {
      stageId: true,
      ordinal: true,
      status: true,
      attempts: true,
      maxAttempts: true,
      startedAt: true,
      completedAt: true,
      nextAttemptAt: true,
      actions: true,
      gaps: true,
      output: true,
      errorCode: true,
      evidence: {
        select: {
          actionId: true,
          kind: true,
          dedupKey: true,
          value: true,
          observation: true,
          source: true,
        },
      },
    },
  },
  events: {
    orderBy: { sequence: "asc" },
    select: {
      sequence: true,
      type: true,
      actor: true,
      detail: true,
      createdAt: true,
    },
  },
} satisfies Prisma.PlaybookRunSelect;

export async function getPlaybookRunForUser(userId: string, runId: string) {
  return prisma.playbookRun.findFirst({
    where: {
      id: runId,
      userId,
      storedEmail: { expiresAt: { gt: new Date() } },
    },
    select: RUN_VIEW_SELECT,
  });
}

/** The newest Playbook run for one of the user's emails, or null. */
export async function latestPlaybookRunForEmail(
  userId: string,
  emailId: string,
) {
  return prisma.playbookRun.findFirst({
    where: {
      storedEmailId: emailId,
      userId,
      storedEmail: { expiresAt: { gt: new Date() } },
    },
    orderBy: { createdAt: "desc" },
    select: RUN_VIEW_SELECT,
  });
}

/**
 * Records the user's decision on a recommended action. This only writes an
 * audit event: MailShield never executes a response action itself, and no
 * action runs because of an approval recorded here.
 */
export async function decidePlaybookAction(
  userId: string,
  runId: string,
  actionId: string,
  decision: "APPROVED" | "DECLINED",
) {
  const run = await getPlaybookRunForUser(userId, runId);
  if (!run) throw new Error("PLAYBOOK_RUN_NOT_FOUND");
  const { presentRun } = await import("../investigation/view");
  const action = presentRun(run).recommendedActions.find(
    (item) => item.id === actionId,
  );
  if (!action) throw new Error("ACTION_NOT_FOUND");
  if (action.status !== "PENDING_APPROVAL")
    throw new Error("ACTION_ALREADY_DECIDED");
  await prisma.$transaction((tx) =>
    event(
      tx,
      run.id,
      decision === "APPROVED" ? "USER_ACTION_APPROVED" : "USER_ACTION_DECLINED",
      "USER",
      { actionId, type: action.type, target: action.target, executed: false },
    ),
  );
  return { actionId, decision, executed: false };
}
