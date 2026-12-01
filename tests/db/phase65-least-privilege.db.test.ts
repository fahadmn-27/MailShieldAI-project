import test from "node:test";
import assert from "node:assert/strict";
import { loadServerModules, skipReason, uniqueId } from "./helpers";

/*
 * Phase 6.5 (Option C): by default the website Gmail integration is dormant.
 * (Route guards are checked in tests/phase65-least-privilege.test.ts.)
 * No restricted Gmail scope can be requested, no Gmail API client can be
 * built from stored website tokens, every website Gmail route answers
 * "disabled" before touching the database or Google, labels are no-ops, and
 * website Gmail Deep Check points to the Gmail Add-on.
 */
delete process.env.GMAIL_MONITORING_ENABLED;
delete process.env.GMAIL_RESTRICTED_SCOPES_VERIFIED;

test(
  "no restricted Gmail scope can be requested, and earlier grants are never merged",
  { skip: skipReason },
  async () => {
    const { load } = await loadServerModules();
    const oauth = await load("lib/gmail/oauth.ts");
    for (const upgrade of [false, true])
      assert.throws(
        () => oauth.beginOAuth("user-x", upgrade),
        /GMAIL_RESTRICTED_SCOPE_BLOCKED/,
      );
  },
);

test(
  "no Gmail API client is built from stored website tokens; labels are no-ops; website Gmail Deep Check points to the add-on",
  { skip: skipReason },
  async () => {
    const { load } = await loadServerModules();
    const { prisma } = await load("lib/db.ts");
    const { encryptSecret } = await load("lib/token-crypto.ts");
    const client = await load("lib/gmail/client.ts");
    const labels = await load("lib/gmail/labels.ts");
    const deepCheck = await load("lib/deep-check/service.ts");
    const authz = await load("lib/deep-check/authorization.ts");
    const userId = uniqueId("lp");
    await prisma.user.create({
      data: { id: userId, email: `${userId}@example.test` },
    });
    try {
      const connection = await prisma.gmailConnection.create({
        data: {
          userId,
          mailboxEmail: `${userId}@example.test`,
          accessTokenEncrypted: encryptSecret("old-broad-token"),
          refreshTokenEncrypted: encryptSecret("old-refresh"),
          tokenExpiresAt: new Date(Date.now() + 3_600_000),
          status: "CONNECTED",
          labelsEnabled: true,
          grantedScopes:
            "https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/gmail.modify",
        },
      });
      await assert.rejects(
        () => client.gmailFor(connection),
        /GMAIL_INTEGRATION_DISABLED/,
      );
      const email = await prisma.storedEmail.create({
        data: {
          userId,
          source: "GMAIL",
          gmailMessageId: "msg-dormant",
          gmailConnectionId: connection.id,
          sender: "a@example.com",
          subject: "Synthetic",
          recipients: { to: [], cc: [], bcc: [] },
          selectedHeaders: {},
          expiresAt: new Date(Date.now() + 86_400_000),
        },
      });
      assert.equal(await labels.syncEmailLabel(userId, email.id), "DISABLED");
      assert.deepEqual(await labels.syncPendingLabels(userId), {
        applied: 0,
        failed: 0,
      });
      assert.deepEqual(await labels.removeMailShieldLabels(userId), {
        removed: 0,
      });
      // Even inside an authorized Deep Check, website Gmail content fetching
      // is refused: Gmail Deep Checks go through the add-on.
      const record = await authz.createDeepCheckAuthorization(
        userId,
        email.id,
        {
          allowUrlSubmission: false,
          allowFileUpload: false,
        },
      );
      await assert.rejects(
        () =>
          authz.withDeepCheck(record.id, { userId, emailId: email.id }, () =>
            deepCheck.ensureEmailContent(userId, email.id),
          ),
        /GMAIL_INTEGRATION_DISABLED/,
      );
    } finally {
      await prisma.user.deleteMany({ where: { id: userId } });
      await prisma.$disconnect();
    }
  },
);
