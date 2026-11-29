-- Playbook Phase 3: agent engine, provider, tool mode, and usage per run. Additive only.
-- AlterTable
ALTER TABLE "PlaybookRun" ADD COLUMN     "agentModel" TEXT,
ADD COLUMN     "agentProvider" TEXT,
ADD COLUMN     "engine" TEXT NOT NULL DEFAULT 'LOCAL_COLLECTORS',
ADD COLUMN     "estimatedCostMicros" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "inputTokens" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "outputTokens" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "simulated" BOOLEAN NOT NULL DEFAULT false,
ADD COLUMN     "toolMode" TEXT NOT NULL DEFAULT 'unavailable';

