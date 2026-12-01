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

