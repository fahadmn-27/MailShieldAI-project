import "server-only";
import { Prisma } from "./generated/prisma/client";
import { prisma } from "./db";
import { expiresAt } from "./gmail/sync";
import { parseEml, EML_FILE_SIZE_LIMIT } from "./eml-core";
import { encryptRawUpload } from "./raw-message";
import { storeUploadedEmailContent } from "./email-content";
export { parseEml, EML_FILE_SIZE_LIMIT } from "./eml-core";

export async function storeEmlUpload(userId: string, file: File) {
  if (file.size > EML_FILE_SIZE_LIMIT) throw new Error("EML_TOO_LARGE");
  const bytes = Buffer.from(await file.arrayBuffer());
  const parsed = await parseEml(bytes, file.name);
  const duplicate = await prisma.storedEmail.findUnique({
    where: { userId_contentHash: { userId, contentHash: parsed.contentHash } },
    select: { id: true },
  });
  if (duplicate) throw new Error("DUPLICATE_EML");
  const retention = expiresAt();
  // The original file is kept only encrypted, bound to this user, and only
  // until the email's retention timestamp. It is needed for independent
  // DKIM/SPF/DMARC verification in the Playbook header-analysis stage.
  const raw = encryptRawUpload(bytes, userId);
  const stored = await prisma.storedEmail.create({
    data: {
      userId,
      source: "EML_UPLOAD",
      contentHash: parsed.contentHash,
      uploadFileName: file.name.slice(0, 255),
      uploadedAt: new Date(),
      sender: parsed.sender,
      replyTo: parsed.replyTo,
      recipients: parsed.recipients as Prisma.InputJsonValue,
      subject: parsed.subject,
      receivedAt: parsed.receivedAt,
      // The body is stored only encrypted (EmailContent), never as plain text.
      plainTextBody: null,
      selectedHeaders: parsed.selectedHeaders as Prisma.InputJsonValue,
      rawHeaders: parsed.rawHeaders as Prisma.InputJsonValue,
      contentTruncated: parsed.contentTruncated,
      parseNote: parsed.parseNote,
      processingStatus: "NOT_ANALYZED",
      expiresAt: retention,
      attachments: { create: parsed.attachments },
      rawMessage: {
        create: {
          userId,
          ciphertext: raw.ciphertext,
          sha256: raw.sha256,
          sizeBytes: raw.sizeBytes,
          keyVersion: raw.keyVersion,
          expiresAt: retention,
        },
      },
    },
  });
  await storeUploadedEmailContent(
    userId,
    stored.id,
    {
      plainTextBody: parsed.plainTextBody,
      extractedLinks: parsed.extractedLinks,
    },
    retention,
  );
  return stored;
}
