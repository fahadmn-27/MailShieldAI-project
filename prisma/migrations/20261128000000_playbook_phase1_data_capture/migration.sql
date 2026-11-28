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
