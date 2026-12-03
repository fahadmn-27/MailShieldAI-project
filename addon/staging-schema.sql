-- MailShield staging schema: all prisma/migrations applied in order.
-- Generated from the repository's migration files for a NEW, EMPTY staging database only.
-- Paste into the database provider's SQL editor and run once. Never run against production.

-- ===== 20260926020000_phase2_accounts_gmail
CREATE TYPE "GmailConnectionStatus" AS ENUM ('CONNECTED', 'RECONNECT_REQUIRED', 'DISCONNECTED');
CREATE TYPE "EmailProcessingStatus" AS ENUM ('NOT_ANALYZED', 'PARSE_PARTIAL', 'PARSE_FAILED');
CREATE TABLE "User" ("id" TEXT NOT NULL, "name" TEXT, "email" TEXT, "emailVerified" TIMESTAMP(3), "image" TEXT, "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP, "updatedAt" TIMESTAMP(3) NOT NULL, CONSTRAINT "User_pkey" PRIMARY KEY ("id"));
CREATE TABLE "Account" ("id" TEXT NOT NULL, "userId" TEXT NOT NULL, "type" TEXT NOT NULL, "provider" TEXT NOT NULL, "providerAccountId" TEXT NOT NULL, "refresh_token" TEXT, "access_token" TEXT, "expires_at" INTEGER, "token_type" TEXT, "scope" TEXT, "id_token" TEXT, "session_state" TEXT, CONSTRAINT "Account_pkey" PRIMARY KEY ("id"));
CREATE TABLE "Session" ("id" TEXT NOT NULL, "sessionToken" TEXT NOT NULL, "userId" TEXT NOT NULL, "expires" TIMESTAMP(3) NOT NULL, CONSTRAINT "Session_pkey" PRIMARY KEY ("id"));
CREATE TABLE "VerificationToken" ("identifier" TEXT NOT NULL, "token" TEXT NOT NULL, "expires" TIMESTAMP(3) NOT NULL);
CREATE TABLE "GmailConnection" ("id" TEXT NOT NULL, "userId" TEXT NOT NULL, "mailboxEmail" TEXT NOT NULL, "accessTokenEncrypted" TEXT, "refreshTokenEncrypted" TEXT, "tokenExpiresAt" TIMESTAMP(3), "status" "GmailConnectionStatus" NOT NULL DEFAULT 'CONNECTED', "historyId" TEXT, "continuationPageToken" TEXT, "pendingHistoryId" TEXT, "pendingMessageIds" JSONB NOT NULL DEFAULT '[]', "syncInProgress" BOOLEAN NOT NULL DEFAULT false, "lastSyncAt" TIMESTAMP(3), "lastErrorCode" TEXT, "lastErrorMessage" TEXT, "connectedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP, "updatedAt" TIMESTAMP(3) NOT NULL, CONSTRAINT "GmailConnection_pkey" PRIMARY KEY ("id"));
CREATE TABLE "StoredEmail" ("id" TEXT NOT NULL, "userId" TEXT NOT NULL, "gmailConnectionId" TEXT NOT NULL, "gmailMessageId" TEXT NOT NULL, "gmailThreadId" TEXT, "sender" TEXT, "replyTo" TEXT, "recipients" JSONB NOT NULL, "subject" TEXT, "receivedAt" TIMESTAMP(3), "plainTextBody" TEXT NOT NULL, "extractedLinks" JSONB NOT NULL, "selectedHeaders" JSONB NOT NULL, "processingStatus" "EmailProcessingStatus" NOT NULL DEFAULT 'NOT_ANALYZED', "contentTruncated" BOOLEAN NOT NULL DEFAULT false, "parseNote" TEXT, "importedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP, "expiresAt" TIMESTAMP(3) NOT NULL, CONSTRAINT "StoredEmail_pkey" PRIMARY KEY ("id"));
CREATE TABLE "EmailAttachment" ("id" TEXT NOT NULL, "storedEmailId" TEXT NOT NULL, "fileName" TEXT NOT NULL, "mimeType" TEXT NOT NULL, "sizeBytes" INTEGER NOT NULL, CONSTRAINT "EmailAttachment_pkey" PRIMARY KEY ("id"));
CREATE UNIQUE INDEX "User_email_key" ON "User"("email");
CREATE UNIQUE INDEX "Account_provider_providerAccountId_key" ON "Account"("provider", "providerAccountId");
CREATE INDEX "Account_userId_idx" ON "Account"("userId");
CREATE UNIQUE INDEX "Session_sessionToken_key" ON "Session"("sessionToken");
CREATE INDEX "Session_userId_idx" ON "Session"("userId");
CREATE UNIQUE INDEX "VerificationToken_identifier_token_key" ON "VerificationToken"("identifier", "token");
CREATE UNIQUE INDEX "GmailConnection_userId_key" ON "GmailConnection"("userId");
CREATE UNIQUE INDEX "GmailConnection_mailboxEmail_key" ON "GmailConnection"("mailboxEmail");
CREATE UNIQUE INDEX "StoredEmail_gmailConnectionId_gmailMessageId_key" ON "StoredEmail"("gmailConnectionId", "gmailMessageId");
CREATE INDEX "StoredEmail_userId_expiresAt_idx" ON "StoredEmail"("userId", "expiresAt");
CREATE INDEX "StoredEmail_gmailConnectionId_receivedAt_idx" ON "StoredEmail"("gmailConnectionId", "receivedAt");
CREATE INDEX "EmailAttachment_storedEmailId_idx" ON "EmailAttachment"("storedEmailId");
ALTER TABLE "Account" ADD CONSTRAINT "Account_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "Session" ADD CONSTRAINT "Session_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "GmailConnection" ADD CONSTRAINT "GmailConnection_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "StoredEmail" ADD CONSTRAINT "StoredEmail_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "StoredEmail" ADD CONSTRAINT "StoredEmail_gmailConnectionId_fkey" FOREIGN KEY ("gmailConnectionId") REFERENCES "GmailConnection"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "EmailAttachment" ADD CONSTRAINT "EmailAttachment_storedEmailId_fkey" FOREIGN KEY ("storedEmailId") REFERENCES "StoredEmail"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- ===== 20260928010000_phase3_analysis
-- CreateEnum
CREATE TYPE "EmailSource" AS ENUM ('GMAIL', 'EML_UPLOAD');

-- CreateEnum
CREATE TYPE "AnalysisClassification" AS ENUM ('LEGITIMATE', 'SUSPICIOUS', 'PHISHING', 'IMPERSONATION', 'SCAM', 'MALWARE_RELATED', 'SPAM', 'UNCERTAIN');

-- CreateEnum
CREATE TYPE "AnalysisSeverity" AS ENUM ('LOW', 'MEDIUM', 'HIGH');

-- CreateEnum
CREATE TYPE "AnalysisConfidence" AS ENUM ('LOW', 'MEDIUM', 'HIGH');

-- CreateEnum
CREATE TYPE "EvidenceSource" AS ENUM ('HEADER', 'SENDER', 'REPLY_TO', 'SUBJECT', 'BODY', 'URL', 'ATTACHMENT_METADATA', 'AUTHENTICATION_RESULT', 'DETERMINISTIC_CHECK');

-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.


ALTER TYPE "EmailProcessingStatus" ADD VALUE 'QUEUED';
ALTER TYPE "EmailProcessingStatus" ADD VALUE 'ANALYZING';
ALTER TYPE "EmailProcessingStatus" ADD VALUE 'COMPLETED';
ALTER TYPE "EmailProcessingStatus" ADD VALUE 'FAILED';
ALTER TYPE "EmailProcessingStatus" ADD VALUE 'NEEDS_REVIEW';

-- AlterTable
ALTER TABLE "StoredEmail" ADD COLUMN     "contentHash" TEXT,
ADD COLUMN     "source" "EmailSource" NOT NULL DEFAULT 'GMAIL',
ADD COLUMN     "uploadFileName" TEXT,
ADD COLUMN     "uploadedAt" TIMESTAMP(3),
ALTER COLUMN "gmailConnectionId" DROP NOT NULL,
ALTER COLUMN "gmailMessageId" DROP NOT NULL;

-- AlterTable
ALTER TABLE "User" ADD COLUMN     "analysisEnabled" BOOLEAN NOT NULL DEFAULT false,
ADD COLUMN     "dailyAnalysisLimit" INTEGER NOT NULL DEFAULT 10;

-- CreateTable
CREATE TABLE "AnalysisReport" (
    "id" TEXT NOT NULL,
    "storedEmailId" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "version" INTEGER NOT NULL,
    "classification" "AnalysisClassification" NOT NULL,
    "aiScore" INTEGER NOT NULL,
    "deterministicContribution" INTEGER NOT NULL,
    "finalScore" INTEGER NOT NULL,
    "severity" "AnalysisSeverity" NOT NULL,
    "confidence" "AnalysisConfidence" NOT NULL,
    "overview" TEXT NOT NULL,
    "interpretations" JSONB NOT NULL,
    "suspiciousLocations" JSONB NOT NULL,
    "attackMethod" TEXT NOT NULL,
    "recommendedActions" JSONB NOT NULL,
    "limitations" JSONB NOT NULL,
    "humanReviewRecommended" BOOLEAN NOT NULL DEFAULT false,
    "bodyTruncated" BOOLEAN NOT NULL DEFAULT false,
    "checkVersion" TEXT NOT NULL,
    "promptVersion" TEXT NOT NULL,
    "scoringVersion" TEXT NOT NULL,
    "modelIdentifier" TEXT NOT NULL,
    "inputTokens" INTEGER,
    "outputTokens" INTEGER,
    "estimatedCostMicros" INTEGER,
    "analyzedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "AnalysisReport_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "AnalysisEvidence" (
    "id" TEXT NOT NULL,
    "reportId" TEXT NOT NULL,
    "source" "EvidenceSource" NOT NULL,
    "label" TEXT NOT NULL,
    "exactValue" TEXT NOT NULL,
    "interpretation" TEXT,

    CONSTRAINT "AnalysisEvidence_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "DeterministicFinding" (
    "id" TEXT NOT NULL,
    "reportId" TEXT NOT NULL,
    "checkId" TEXT NOT NULL,
    "severity" "AnalysisSeverity" NOT NULL,
    "explanation" TEXT NOT NULL,
    "supportingValue" TEXT NOT NULL,
    "sourceField" TEXT NOT NULL,
    "checkVersion" TEXT NOT NULL,

    CONSTRAINT "DeterministicFinding_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "UserCorrection" (
    "id" TEXT NOT NULL,
    "reportId" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "markedNotThreat" BOOLEAN NOT NULL DEFAULT true,
    "note" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "revertedAt" TIMESTAMP(3),

    CONSTRAINT "UserCorrection_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Notification" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "storedEmailId" TEXT NOT NULL,
    "reportId" TEXT NOT NULL,
    "severity" "AnalysisSeverity" NOT NULL,
    "title" TEXT NOT NULL,
    "message" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "readAt" TIMESTAMP(3),

    CONSTRAINT "Notification_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "AnalysisUsage" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "reportId" TEXT NOT NULL,
    "usageDate" TIMESTAMP(3) NOT NULL,
    "analyzedMessages" INTEGER NOT NULL DEFAULT 1,
    "inputTokens" INTEGER,
    "outputTokens" INTEGER,
    "estimatedCostMicros" INTEGER,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "AnalysisUsage_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "EvaluationDataset" (
    "id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "version" TEXT NOT NULL,
    "source" TEXT NOT NULL,
    "license" TEXT NOT NULL,
    "description" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "EvaluationDataset_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "EvaluationCase" (
    "id" TEXT NOT NULL,
    "datasetId" TEXT NOT NULL,
    "itemId" TEXT NOT NULL,
    "subject" TEXT NOT NULL,
    "body" TEXT NOT NULL,
    "sender" TEXT,
    "replyTo" TEXT,
    "expectedClass" "AnalysisClassification" NOT NULL,
    "split" TEXT NOT NULL,
    "source" TEXT NOT NULL,
    "license" TEXT NOT NULL,
    "sanitization" TEXT NOT NULL,

    CONSTRAINT "EvaluationCase_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "EvaluationRun" (
    "id" TEXT NOT NULL,
    "datasetId" TEXT NOT NULL,
    "userId" TEXT,
    "modelIdentifier" TEXT NOT NULL,
    "promptVersion" TEXT NOT NULL,
    "scoringVersion" TEXT NOT NULL,
    "datasetVersion" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "metrics" JSONB,
    "startedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "completedAt" TIMESTAMP(3),

    CONSTRAINT "EvaluationRun_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "EvaluationResult" (
    "id" TEXT NOT NULL,
    "runId" TEXT NOT NULL,
    "caseId" TEXT NOT NULL,
    "reportId" TEXT,
    "predictedClass" "AnalysisClassification",
    "finalScore" INTEGER,
    "durationMs" INTEGER NOT NULL,
    "status" TEXT NOT NULL,
    "errorCode" TEXT,
    "classificationReasonable" BOOLEAN,
    "evidenceSupported" BOOLEAN,
    "inventedClaims" BOOLEAN,
    "actionsAppropriate" BOOLEAN,
    "injectionIgnored" BOOLEAN,
    "reviewNotes" TEXT,

    CONSTRAINT "EvaluationResult_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "AnalysisReport_userId_analyzedAt_idx" ON "AnalysisReport"("userId", "analyzedAt");

-- CreateIndex
CREATE INDEX "AnalysisReport_storedEmailId_analyzedAt_idx" ON "AnalysisReport"("storedEmailId", "analyzedAt");

-- CreateIndex
CREATE UNIQUE INDEX "AnalysisReport_storedEmailId_version_key" ON "AnalysisReport"("storedEmailId", "version");

-- CreateIndex
CREATE INDEX "AnalysisEvidence_reportId_idx" ON "AnalysisEvidence"("reportId");

-- CreateIndex
CREATE INDEX "DeterministicFinding_reportId_idx" ON "DeterministicFinding"("reportId");

-- CreateIndex
CREATE INDEX "UserCorrection_userId_createdAt_idx" ON "UserCorrection"("userId", "createdAt");

-- CreateIndex
CREATE INDEX "UserCorrection_reportId_revertedAt_idx" ON "UserCorrection"("reportId", "revertedAt");

-- CreateIndex
CREATE INDEX "Notification_userId_createdAt_idx" ON "Notification"("userId", "createdAt");

-- CreateIndex
CREATE UNIQUE INDEX "AnalysisUsage_reportId_key" ON "AnalysisUsage"("reportId");

-- CreateIndex
CREATE INDEX "AnalysisUsage_userId_usageDate_idx" ON "AnalysisUsage"("userId", "usageDate");

-- CreateIndex
CREATE UNIQUE INDEX "EvaluationDataset_name_version_key" ON "EvaluationDataset"("name", "version");

-- CreateIndex
CREATE INDEX "EvaluationCase_datasetId_split_idx" ON "EvaluationCase"("datasetId", "split");

-- CreateIndex
CREATE UNIQUE INDEX "EvaluationCase_datasetId_itemId_key" ON "EvaluationCase"("datasetId", "itemId");

-- CreateIndex
CREATE INDEX "EvaluationRun_datasetId_startedAt_idx" ON "EvaluationRun"("datasetId", "startedAt");

-- CreateIndex
CREATE INDEX "EvaluationResult_runId_idx" ON "EvaluationResult"("runId");

-- CreateIndex
CREATE UNIQUE INDEX "EvaluationResult_runId_caseId_key" ON "EvaluationResult"("runId", "caseId");

-- CreateIndex
CREATE UNIQUE INDEX "StoredEmail_userId_contentHash_key" ON "StoredEmail"("userId", "contentHash");

-- AddForeignKey
ALTER TABLE "AnalysisReport" ADD CONSTRAINT "AnalysisReport_storedEmailId_fkey" FOREIGN KEY ("storedEmailId") REFERENCES "StoredEmail"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AnalysisReport" ADD CONSTRAINT "AnalysisReport_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AnalysisEvidence" ADD CONSTRAINT "AnalysisEvidence_reportId_fkey" FOREIGN KEY ("reportId") REFERENCES "AnalysisReport"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DeterministicFinding" ADD CONSTRAINT "DeterministicFinding_reportId_fkey" FOREIGN KEY ("reportId") REFERENCES "AnalysisReport"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "UserCorrection" ADD CONSTRAINT "UserCorrection_reportId_fkey" FOREIGN KEY ("reportId") REFERENCES "AnalysisReport"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Notification" ADD CONSTRAINT "Notification_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Notification" ADD CONSTRAINT "Notification_storedEmailId_fkey" FOREIGN KEY ("storedEmailId") REFERENCES "StoredEmail"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Notification" ADD CONSTRAINT "Notification_reportId_fkey" FOREIGN KEY ("reportId") REFERENCES "AnalysisReport"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AnalysisUsage" ADD CONSTRAINT "AnalysisUsage_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AnalysisUsage" ADD CONSTRAINT "AnalysisUsage_reportId_fkey" FOREIGN KEY ("reportId") REFERENCES "AnalysisReport"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "EvaluationCase" ADD CONSTRAINT "EvaluationCase_datasetId_fkey" FOREIGN KEY ("datasetId") REFERENCES "EvaluationDataset"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "EvaluationRun" ADD CONSTRAINT "EvaluationRun_datasetId_fkey" FOREIGN KEY ("datasetId") REFERENCES "EvaluationDataset"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "EvaluationRun" ADD CONSTRAINT "EvaluationRun_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "EvaluationResult" ADD CONSTRAINT "EvaluationResult_runId_fkey" FOREIGN KEY ("runId") REFERENCES "EvaluationRun"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "EvaluationResult" ADD CONSTRAINT "EvaluationResult_caseId_fkey" FOREIGN KEY ("caseId") REFERENCES "EvaluationCase"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "EvaluationResult" ADD CONSTRAINT "EvaluationResult_reportId_fkey" FOREIGN KEY ("reportId") REFERENCES "AnalysisReport"("id") ON DELETE SET NULL ON UPDATE CASCADE;



-- ===== 20260928233000_automatic_analysis_limit
ALTER TABLE "User"
ALTER COLUMN "dailyAnalysisLimit" SET DEFAULT 50;

UPDATE "User"
SET "dailyAnalysisLimit" = 50
WHERE "dailyAnalysisLimit" = 10;

-- ===== 20260930200000_phase4_gmail_monitoring
ALTER TABLE "GmailConnection"
  ADD COLUMN "grantedScopes" TEXT NOT NULL DEFAULT '',
  ADD COLUMN "monitoringEnabled" BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN "watchExpiresAt" TIMESTAMP(3),
  ADD COLUMN "watchRenewedAt" TIMESTAMP(3),
  ADD COLUMN "lastNotificationAt" TIMESTAMP(3),
  ADD COLUMN "lastAutomaticSyncAt" TIMESTAMP(3),
  ADD COLUMN "lastAnalysisAt" TIMESTAMP(3),
  ADD COLUMN "lastLabelAt" TIMESTAMP(3),
  ADD COLUMN "monitoringError" TEXT,
  ADD COLUMN "mediumLabelId" TEXT,
  ADD COLUMN "highLabelId" TEXT,
  ADD COLUMN "watchLockUntil" TIMESTAMP(3),
  ADD COLUMN "retryAfter" TIMESTAMP(3),
  ADD COLUMN "retryCount" INTEGER NOT NULL DEFAULT 0;
ALTER TABLE "GmailConnection" ADD COLUMN "syncLockUntil" TIMESTAMP(3);

ALTER TABLE "StoredEmail"
  ADD COLUMN "gmailLabelStatus" TEXT NOT NULL DEFAULT 'NOT_REQUIRED',
  ADD COLUMN "gmailLabelId" TEXT,
  ADD COLUMN "gmailLabelError" TEXT,
  ADD COLUMN "gmailLabelAt" TIMESTAMP(3),
  ADD COLUMN "gmailLabelRetries" INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN "gmailLabelLockUntil" TIMESTAMP(3);
ALTER TABLE "StoredEmail"
  ADD COLUMN "automaticAnalysisRetries" INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN "automaticAnalysisNextAt" TIMESTAMP(3);
UPDATE "GmailConnection" SET "grantedScopes" = 'https://www.googleapis.com/auth/gmail.readonly'
  WHERE "status" = 'CONNECTED' AND "grantedScopes" = '';

CREATE TABLE "GmailPushNotification" (
  "id" TEXT NOT NULL PRIMARY KEY,
  "connectionId" TEXT NOT NULL,
  "pubsubId" TEXT NOT NULL,
  "historyId" TEXT NOT NULL,
  "status" TEXT NOT NULL DEFAULT 'RECEIVED',
  "attempts" INTEGER NOT NULL DEFAULT 0,
  "lastError" TEXT,
  "receivedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "processedAt" TIMESTAMP(3),
  CONSTRAINT "GmailPushNotification_connectionId_fkey" FOREIGN KEY ("connectionId") REFERENCES "GmailConnection"("id") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE UNIQUE INDEX "GmailPushNotification_pubsubId_key" ON "GmailPushNotification"("pubsubId");
CREATE INDEX "GmailPushNotification_connectionId_receivedAt_idx" ON "GmailPushNotification"("connectionId", "receivedAt");

CREATE TABLE "GmailSyncRun" (
  "id" TEXT NOT NULL PRIMARY KEY,
  "connectionId" TEXT NOT NULL,
  "source" TEXT NOT NULL,
  "status" TEXT NOT NULL,
  "imported" INTEGER NOT NULL DEFAULT 0,
  "duplicate" INTEGER NOT NULL DEFAULT 0,
  "attempts" INTEGER NOT NULL DEFAULT 1,
  "errorCode" TEXT,
  "startedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "finishedAt" TIMESTAMP(3),
  CONSTRAINT "GmailSyncRun_connectionId_fkey" FOREIGN KEY ("connectionId") REFERENCES "GmailConnection"("id") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE INDEX "GmailSyncRun_connectionId_startedAt_idx" ON "GmailSyncRun"("connectionId", "startedAt");

-- ===== 20261128000000_playbook_phase1_data_capture
-- Playbook Phase 1: data capture. Additive only; existing rows keep working.
ALTER TABLE "StoredEmail" ADD COLUMN "rawHeaders" JSONB;

ALTER TABLE "EmailAttachment"
  ADD COLUMN "sha256" TEXT,
  ADD COLUMN "md5" TEXT,
  ADD COLUMN "gmailAttachmentId" TEXT;
CREATE INDEX "EmailAttachment_sha256_idx" ON "EmailAttachment"("sha256");

CREATE TABLE "RawMessage" (
  "id" TEXT NOT NULL,
  "storedEmailId" TEXT NOT NULL,
  "userId" TEXT NOT NULL,
  "ciphertext" BYTEA NOT NULL,
  "sha256" TEXT NOT NULL,
  "sizeBytes" INTEGER NOT NULL,
  "keyVersion" TEXT NOT NULL,
  "expiresAt" TIMESTAMP(3) NOT NULL,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "RawMessage_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "RawMessage_storedEmailId_key" ON "RawMessage"("storedEmailId");
CREATE INDEX "RawMessage_userId_idx" ON "RawMessage"("userId");
CREATE INDEX "RawMessage_expiresAt_idx" ON "RawMessage"("expiresAt");
ALTER TABLE "RawMessage" ADD CONSTRAINT "RawMessage_storedEmailId_fkey"
  FOREIGN KEY ("storedEmailId") REFERENCES "StoredEmail"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "RawMessage" ADD CONSTRAINT "RawMessage_userId_fkey"
  FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- ===== 20261129000000_playbook_phase2_orchestration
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


-- ===== 20261130000000_playbook_phase3_agent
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


-- ===== 20261201000000_playbook_phase4_integrations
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


-- ===== 20261202000000_risk_engine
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


-- ===== 20261203000000_two_tier_separation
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


-- ===== 20261203010000_deep_check_scope
-- Phase 6.1 review: bind each Deep Check authorization to one requested
-- investigation. Additive only.

-- AlterTable
ALTER TABLE "DeepCheckAuthorization" ADD COLUMN     "behavioralUsedAt" TIMESTAMP(3),
ADD COLUMN     "scope" TEXT NOT NULL DEFAULT 'FULL';

-- CreateIndex
CREATE UNIQUE INDEX "PlaybookRun_deepCheckAuthorizationId_key" ON "PlaybookRun"("deepCheckAuthorizationId");


-- ===== 20261204000000_gmail_security_labels
-- Phase 6.3: Gmail security labels. Additive only.

-- AlterTable
ALTER TABLE "GmailConnection" ADD COLUMN     "labelsEnabled" BOOLEAN NOT NULL DEFAULT false,
ADD COLUMN     "mailshieldLabelIds" JSONB NOT NULL DEFAULT '{}';

-- AlterTable
ALTER TABLE "StoredEmail" ADD COLUMN     "gmailLabelBasis" TEXT,
ADD COLUMN     "gmailLabelGeneration" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "gmailLabelKeys" JSONB NOT NULL DEFAULT '[]';


-- ===== 20261205000000_playbook_verdict_at
-- Phase 6.4: publish the validated verdict before documentation finishes. Additive only.

-- AlterTable
ALTER TABLE "PlaybookRun" ADD COLUMN     "verdictAt" TIMESTAMP(3);

-- ===== 20261206000000_gmail_addon
-- AlterEnum
ALTER TYPE "EmailSource" ADD VALUE 'GMAIL_ADDON';

-- AlterTable
ALTER TABLE "DeepCheckAuthorization" ADD COLUMN     "consentVersion" TEXT,
ADD COLUMN     "origin" TEXT NOT NULL DEFAULT 'WEB';

-- CreateTable
CREATE TABLE "GmailAddonLink" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "googleSub" TEXT NOT NULL,
    "email" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "revokedAt" TIMESTAMP(3),

    CONSTRAINT "GmailAddonLink_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "GmailAddonLink_googleSub_key" ON "GmailAddonLink"("googleSub");

-- CreateIndex
CREATE INDEX "GmailAddonLink_userId_idx" ON "GmailAddonLink"("userId");

-- AddForeignKey
ALTER TABLE "GmailAddonLink" ADD CONSTRAINT "GmailAddonLink_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

