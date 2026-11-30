import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import {
  asDeepCheck,
  loadServerModules,
  skipReason,
  uniqueId,
} from "./helpers";

test(
  "encrypted raw EML storage enforces ownership, integrity, retention, and cascade",
  { skip: skipReason },
  async () => {
    const { load } = await loadServerModules();
    const { prisma } = await load("lib/db.ts");
    const { storeEmlUpload } = await load("lib/eml.ts");
    const { loadRawMessage } = await load("lib/raw-message.ts");
    const { cleanupExpiredEmails } = await load("lib/cleanup.ts");
    const u1 = uniqueId("user");
    const u2 = uniqueId("user");
    await prisma.user.createMany({
      data: [
        { id: u1, email: `${u1}@example.test` },
        { id: u2, email: `${u2}@example.test` },
      ],
    });
    try {
      const bytes = await readFile(
        new URL("../fixtures/phase3-upload.eml", import.meta.url),
      );
      const email = await storeEmlUpload(
        u1,
        new File([bytes], "phase3-upload.eml"),
      );
      const row = await prisma.rawMessage.findUnique({
        where: { storedEmailId: email.id },
      });
      assert(row, "raw message stored");
      assert(
        !Buffer.from(row.ciphertext).includes(
          Buffer.from("URGENT account verification"),
        ),
      );
      assert.equal(row.expiresAt.getTime(), email.expiresAt.getTime());
      assert(
        Array.isArray(email.rawHeaders.headers) &&
          email.rawHeaders.headers.length > 5,
      );

      // Phase 6.1: the body is stored only encrypted, never as plain text.
      const stored = await prisma.storedEmail.findUnique({
        where: { id: email.id },
        include: { content: true },
      });
      assert.equal(stored.plainTextBody, null);
      assert(stored.content, "encrypted content stored");
      assert(
        !Buffer.from(stored.content.ciphertext).includes(
          Buffer.from("URGENT account verification"),
        ),
      );

      // Raw bytes are readable only inside a Deep Check of this email.
      await assert.rejects(
        () => loadRawMessage(u1, email.id),
        /TIER_VIOLATION/,
      );
      const own = await asDeepCheck(u1, email.id, () =>
        loadRawMessage(u1, email.id),
      );
      assert(
        own.available && own.bytes.equals(bytes),
        "owner reads exact bytes",
      );
      await assert.rejects(
        () => asDeepCheck(u2, email.id, () => loadRawMessage(u2, email.id)),
        /EMAIL_NOT_FOUND/,
        "another user cannot authorize a Deep Check of this email",
      );

      // Ciphertext copied onto another user's email fails authentication.
      const foreign = await prisma.storedEmail.create({
        data: {
          userId: u2,
          source: "EML_UPLOAD",
          recipients: {},
          plainTextBody: "x",
          extractedLinks: [],
          selectedHeaders: {},
          expiresAt: email.expiresAt,
        },
      });
      await prisma.rawMessage.create({
        data: {
          storedEmailId: foreign.id,
          userId: u2,
          ciphertext: row.ciphertext,
          sha256: row.sha256,
          sizeBytes: row.sizeBytes,
          keyVersion: row.keyVersion,
          expiresAt: row.expiresAt,
        },
      });
      assert.equal(
        (
          await asDeepCheck(u2, foreign.id, () =>
            loadRawMessage(u2, foreign.id),
          )
        ).available,
        false,
      );

      await assert.rejects(
        () => storeEmlUpload(u1, new File([bytes], "again.eml")),
        /DUPLICATE_EML/,
      );

      const past = new Date(Date.now() - 1000);
      await prisma.storedEmail.update({
        where: { id: email.id },
        data: { expiresAt: past },
      });
      await prisma.rawMessage.update({
        where: { storedEmailId: email.id },
        data: { expiresAt: past },
      });
      await assert.rejects(
        () => asDeepCheck(u1, email.id, () => loadRawMessage(u1, email.id)),
        /EMAIL_NOT_FOUND/,
        "expired is unreadable before cleanup",
      );
      const cleaned = await cleanupExpiredEmails();
      assert(cleaned.rawMessages >= 1);
      assert.equal(
        await prisma.rawMessage.count({ where: { storedEmailId: email.id } }),
        0,
      );
      assert.equal(
        await prisma.storedEmail.count({ where: { id: email.id } }),
        0,
      );
    } finally {
      await prisma.user.deleteMany({ where: { id: { in: [u1, u2] } } });
      assert.equal(
        await prisma.rawMessage.count({ where: { userId: { in: [u1, u2] } } }),
        0,
        "account deletion cascades",
      );
      await prisma.$disconnect();
    }
  },
);
