-- Phase 6.4: publish the validated verdict before documentation finishes. Additive only.

-- AlterTable
ALTER TABLE "PlaybookRun" ADD COLUMN     "verdictAt" TIMESTAMP(3);
