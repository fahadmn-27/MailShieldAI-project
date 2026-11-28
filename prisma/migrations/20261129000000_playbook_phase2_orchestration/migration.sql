-- Playbook Phase 2: persistent, resumable investigations. Additive only.
-- CreateEnum
CREATE TYPE "PlaybookRunStatus" AS ENUM ('QUEUED', 'RUNNING', 'WAITING', 'COMPLETED', 'COMPLETED_WITH_GAPS', 'FAILED', 'CANCELLED');

-- CreateEnum
CREATE TYPE "PlaybookStageStatus" AS ENUM ('PENDING', 'RUNNING', 'WAITING_RETRY', 'WAITING_EXTERNAL', 'COMPLETED', 'COMPLETED_WITH_GAPS', 'FAILED', 'CANCELLED');

-- CreateTable
CREATE TABLE "PlaybookRun" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "storedEmailId" TEXT NOT NULL,
    "playbookId" TEXT NOT NULL,
    "playbookVersion" TEXT NOT NULL,
    "status" "PlaybookRunStatus" NOT NULL DEFAULT 'QUEUED',
    "activeKey" TEXT,
    "trigger" TEXT NOT NULL,
    "currentOrdinal" INTEGER NOT NULL DEFAULT 1,
    "leaseOwner" TEXT,
    "leaseUntil" TIMESTAMP(3),
    "nextRunAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "verdict" TEXT,
    "mandatoryGapCount" INTEGER NOT NULL DEFAULT 0,
    "optionalGapCount" INTEGER NOT NULL DEFAULT 0,
    "errorCode" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "startedAt" TIMESTAMP(3),
    "completedAt" TIMESTAMP(3),
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "PlaybookRun_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "PlaybookStageRun" (
    "id" TEXT NOT NULL,
    "runId" TEXT NOT NULL,
    "stageId" TEXT NOT NULL,
    "ordinal" INTEGER NOT NULL,
    "status" "PlaybookStageStatus" NOT NULL DEFAULT 'PENDING',
    "attempts" INTEGER NOT NULL DEFAULT 0,
    "maxAttempts" INTEGER NOT NULL,
    "startedAt" TIMESTAMP(3),
    "completedAt" TIMESTAMP(3),
    "nextAttemptAt" TIMESTAMP(3),
    "actions" JSONB NOT NULL DEFAULT '[]',
    "gaps" JSONB NOT NULL DEFAULT '[]',
    "output" JSONB,
    "errorCode" TEXT,

    CONSTRAINT "PlaybookStageRun_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "PlaybookEvent" (
    "id" TEXT NOT NULL,
    "sequence" SERIAL NOT NULL,
    "runId" TEXT NOT NULL,
    "stageRunId" TEXT,
    "type" TEXT NOT NULL,
    "actor" TEXT NOT NULL,
    "detail" JSONB NOT NULL DEFAULT '{}',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "PlaybookEvent_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "PlaybookEvidence" (
    "id" TEXT NOT NULL,
    "runId" TEXT NOT NULL,
    "stageRunId" TEXT NOT NULL,
    "stageId" TEXT NOT NULL,
    "actionId" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "dedupKey" TEXT NOT NULL,
    "value" TEXT NOT NULL,
    "observation" TEXT NOT NULL,
    "source" TEXT NOT NULL,
    "detail" JSONB,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "PlaybookEvidence_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "PlaybookRun_activeKey_key" ON "PlaybookRun"("activeKey");

-- CreateIndex
CREATE INDEX "PlaybookRun_userId_createdAt_idx" ON "PlaybookRun"("userId", "createdAt");

-- CreateIndex
CREATE INDEX "PlaybookRun_storedEmailId_createdAt_idx" ON "PlaybookRun"("storedEmailId", "createdAt");

-- CreateIndex
CREATE INDEX "PlaybookRun_status_nextRunAt_idx" ON "PlaybookRun"("status", "nextRunAt");

-- CreateIndex
CREATE UNIQUE INDEX "PlaybookStageRun_runId_ordinal_key" ON "PlaybookStageRun"("runId", "ordinal");

-- CreateIndex
CREATE UNIQUE INDEX "PlaybookStageRun_runId_stageId_key" ON "PlaybookStageRun"("runId", "stageId");

-- CreateIndex
CREATE INDEX "PlaybookEvent_runId_sequence_idx" ON "PlaybookEvent"("runId", "sequence");

-- CreateIndex
CREATE INDEX "PlaybookEvidence_runId_idx" ON "PlaybookEvidence"("runId");

-- CreateIndex
CREATE INDEX "PlaybookEvidence_stageRunId_idx" ON "PlaybookEvidence"("stageRunId");

-- CreateIndex
CREATE INDEX "PlaybookEvidence_dedupKey_idx" ON "PlaybookEvidence"("dedupKey");

-- AddForeignKey
ALTER TABLE "PlaybookRun" ADD CONSTRAINT "PlaybookRun_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "PlaybookRun" ADD CONSTRAINT "PlaybookRun_storedEmailId_fkey" FOREIGN KEY ("storedEmailId") REFERENCES "StoredEmail"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "PlaybookStageRun" ADD CONSTRAINT "PlaybookStageRun_runId_fkey" FOREIGN KEY ("runId") REFERENCES "PlaybookRun"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "PlaybookEvent" ADD CONSTRAINT "PlaybookEvent_runId_fkey" FOREIGN KEY ("runId") REFERENCES "PlaybookRun"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "PlaybookEvent" ADD CONSTRAINT "PlaybookEvent_stageRunId_fkey" FOREIGN KEY ("stageRunId") REFERENCES "PlaybookStageRun"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "PlaybookEvidence" ADD CONSTRAINT "PlaybookEvidence_runId_fkey" FOREIGN KEY ("runId") REFERENCES "PlaybookRun"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "PlaybookEvidence" ADD CONSTRAINT "PlaybookEvidence_stageRunId_fkey" FOREIGN KEY ("stageRunId") REFERENCES "PlaybookStageRun"("id") ON DELETE CASCADE ON UPDATE CASCADE;

