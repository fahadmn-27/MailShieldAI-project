-- Phase 6.3: Gmail security labels. Additive only.

-- AlterTable
ALTER TABLE "GmailConnection" ADD COLUMN     "labelsEnabled" BOOLEAN NOT NULL DEFAULT false,
ADD COLUMN     "mailshieldLabelIds" JSONB NOT NULL DEFAULT '{}';

-- AlterTable
ALTER TABLE "StoredEmail" ADD COLUMN     "gmailLabelBasis" TEXT,
ADD COLUMN     "gmailLabelGeneration" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "gmailLabelKeys" JSONB NOT NULL DEFAULT '[]';

