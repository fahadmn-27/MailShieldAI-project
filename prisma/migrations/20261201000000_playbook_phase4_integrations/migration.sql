-- Playbook Phase 4: consent fields, external lookup cache, rate limits. Additive only.
-- AlterTable
ALTER TABLE "PlaybookRun" ADD COLUMN     "allowFileUpload" BOOLEAN NOT NULL DEFAULT false,
ADD COLUMN     "allowThreatIntelLookups" BOOLEAN NOT NULL DEFAULT false,
ADD COLUMN     "allowUrlSubmission" BOOLEAN NOT NULL DEFAULT false;

-- AlterTable
ALTER TABLE "User" ADD COLUMN     "threatIntelLookupsEnabled" BOOLEAN NOT NULL DEFAULT false;

-- CreateTable
CREATE TABLE "ExternalLookupCache" (
    "id" TEXT NOT NULL,
    "service" TEXT NOT NULL,
    "keyHash" TEXT NOT NULL,
    "value" JSONB NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ExternalLookupCache_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ExternalRateLimit" (
    "service" TEXT NOT NULL,
    "window" TEXT NOT NULL,
    "windowStart" TIMESTAMP(3) NOT NULL,
    "count" INTEGER NOT NULL DEFAULT 0,

    CONSTRAINT "ExternalRateLimit_pkey" PRIMARY KEY ("service","window","windowStart")
);

-- CreateTable
CREATE TABLE "ExternalServiceState" (
    "service" TEXT NOT NULL,
    "cooldownUntil" TIMESTAMP(3) NOT NULL,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "ExternalServiceState_pkey" PRIMARY KEY ("service")
);

-- CreateIndex
CREATE INDEX "ExternalLookupCache_expiresAt_idx" ON "ExternalLookupCache"("expiresAt");

-- CreateIndex
CREATE UNIQUE INDEX "ExternalLookupCache_service_keyHash_key" ON "ExternalLookupCache"("service", "keyHash");

-- CreateIndex
CREATE INDEX "ExternalRateLimit_windowStart_idx" ON "ExternalRateLimit"("windowStart");

