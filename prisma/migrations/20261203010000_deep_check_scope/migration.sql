-- Phase 6.1 review: bind each Deep Check authorization to one requested
-- investigation. Additive only.

-- AlterTable
ALTER TABLE "DeepCheckAuthorization" ADD COLUMN     "behavioralUsedAt" TIMESTAMP(3),
ADD COLUMN     "scope" TEXT NOT NULL DEFAULT 'FULL';

-- CreateIndex
CREATE UNIQUE INDEX "PlaybookRun_deepCheckAuthorizationId_key" ON "PlaybookRun"("deepCheckAuthorizationId");

