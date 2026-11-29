-- Phase 5: Risk Engine assessments. Additive only.
-- CreateTable
CREATE TABLE "RiskAssessment" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "storedEmailId" TEXT NOT NULL,
    "version" TEXT NOT NULL,
    "inputsHash" TEXT NOT NULL,
    "score" INTEGER NOT NULL,
    "level" TEXT NOT NULL,
    "verdict" TEXT NOT NULL,
    "confidence" DOUBLE PRECISION NOT NULL,
    "confidenceLevel" TEXT NOT NULL,
    "completeness" INTEGER NOT NULL,
    "completenessLevel" TEXT NOT NULL,
    "analysisReportId" TEXT,
    "playbookRunId" TEXT,
    "result" JSONB NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "RiskAssessment_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "RiskAssessment_userId_createdAt_idx" ON "RiskAssessment"("userId", "createdAt");

-- CreateIndex
CREATE INDEX "RiskAssessment_storedEmailId_createdAt_idx" ON "RiskAssessment"("storedEmailId", "createdAt");

-- CreateIndex
CREATE UNIQUE INDEX "RiskAssessment_storedEmailId_inputsHash_key" ON "RiskAssessment"("storedEmailId", "inputsHash");

-- AddForeignKey
ALTER TABLE "RiskAssessment" ADD CONSTRAINT "RiskAssessment_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RiskAssessment" ADD CONSTRAINT "RiskAssessment_storedEmailId_fkey" FOREIGN KEY ("storedEmailId") REFERENCES "StoredEmail"("id") ON DELETE CASCADE ON UPDATE CASCADE;

