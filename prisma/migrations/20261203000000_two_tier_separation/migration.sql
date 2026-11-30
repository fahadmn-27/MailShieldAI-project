-- Phase 6.1: two-tier separation. Additive only: no existing row is changed,
-- moved, or deleted. Legacy plain-text bodies stay where they are until a
-- separately approved migration (scripts/encrypt-legacy-content.ts).

-- AlterTable
ALTER TABLE "PlaybookRun" ADD COLUMN     "deepCheckAuthorizationId" TEXT;

-- AlterTable
ALTER TABLE "StoredEmail" ALTER COLUMN "plainTextBody" DROP NOT NULL,
ALTER COLUMN "extractedLinks" SET DEFAULT '[]';

-- CreateTable
CREATE TABLE "EmailContent" (
    "id" TEXT NOT NULL,
    "storedEmailId" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "ciphertext" BYTEA NOT NULL,
    "keyVersion" TEXT NOT NULL,
    "sizeBytes" INTEGER NOT NULL,
    "linkHostHashes" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "source" TEXT NOT NULL,
    "fetchedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expiresAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "EmailContent_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "DeepCheckAuthorization" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "storedEmailId" TEXT NOT NULL,
    "allowUrlSubmission" BOOLEAN NOT NULL DEFAULT false,
    "allowFileUpload" BOOLEAN NOT NULL DEFAULT false,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "revokedAt" TIMESTAMP(3),

    CONSTRAINT "DeepCheckAuthorization_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "BasicAssessment" (
    "id" TEXT NOT NULL,
    "storedEmailId" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "version" TEXT NOT NULL,
    "inputsHash" TEXT NOT NULL,
    "score" INTEGER NOT NULL,
    "level" TEXT NOT NULL,
    "classification" TEXT NOT NULL,
    "assessment" JSONB NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "BasicAssessment_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "EmailContent_storedEmailId_key" ON "EmailContent"("storedEmailId");

-- CreateIndex
CREATE INDEX "EmailContent_userId_idx" ON "EmailContent"("userId");

-- CreateIndex
CREATE INDEX "EmailContent_expiresAt_idx" ON "EmailContent"("expiresAt");

-- CreateIndex
CREATE INDEX "DeepCheckAuthorization_storedEmailId_userId_idx" ON "DeepCheckAuthorization"("storedEmailId", "userId");

-- CreateIndex
CREATE INDEX "DeepCheckAuthorization_expiresAt_idx" ON "DeepCheckAuthorization"("expiresAt");

-- CreateIndex
CREATE INDEX "BasicAssessment_userId_createdAt_idx" ON "BasicAssessment"("userId", "createdAt");

-- CreateIndex
CREATE UNIQUE INDEX "BasicAssessment_storedEmailId_inputsHash_key" ON "BasicAssessment"("storedEmailId", "inputsHash");

-- AddForeignKey
ALTER TABLE "EmailContent" ADD CONSTRAINT "EmailContent_storedEmailId_fkey" FOREIGN KEY ("storedEmailId") REFERENCES "StoredEmail"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "EmailContent" ADD CONSTRAINT "EmailContent_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DeepCheckAuthorization" ADD CONSTRAINT "DeepCheckAuthorization_storedEmailId_fkey" FOREIGN KEY ("storedEmailId") REFERENCES "StoredEmail"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DeepCheckAuthorization" ADD CONSTRAINT "DeepCheckAuthorization_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "BasicAssessment" ADD CONSTRAINT "BasicAssessment_storedEmailId_fkey" FOREIGN KEY ("storedEmailId") REFERENCES "StoredEmail"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "BasicAssessment" ADD CONSTRAINT "BasicAssessment_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

