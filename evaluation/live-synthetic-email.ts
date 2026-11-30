/*
 * The synthetic email of the recorded live investigation
 * (2026-11-30-live-agent-deepseek), shared so every live benchmark uses
 * exactly the same bytes: reserved example domains, 8.8.8.8, and the
 * harmless EICAR test file named invoice.pdf. No real user's email.
 */
import { EICAR_SHA256 } from "../lib/playbook/tools/external";
import { captureHeaders } from "../lib/headers-core";
import { hashAttachment } from "../lib/attachment-hash";
import { PHISHING_PLAYBOOK } from "../lib/playbook/definition";
import type { InvestigationContext } from "../lib/playbook/stages";

export function liveSyntheticEmail() {
  const eicar = Buffer.from(
    "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
  );
  if (hashAttachment(eicar).sha256 !== EICAR_SHA256)
    throw new Error("EICAR bytes do not match the published hash");
  const header = [
    {
      name: "Received",
      value:
        "from mail.example.com (mail.example.com [8.8.8.8]) by mx.mailshield.test; Mon, 30 Nov 2026 10:00:02 +0000",
    },
    {
      name: "Authentication-Results",
      value:
        "mx.mailshield.test; spf=fail smtp.mailfrom=example.com; dkim=none; dmarc=fail header.from=example.com",
    },
    { name: "Return-Path", value: "<bounce@example.com>" },
    { name: "From", value: "IT Support <it-support@example.com>" },
    { name: "Reply-To", value: "helpdesk@example.org" },
    { name: "To", value: "user@example.net" },
    {
      name: "Subject",
      value: "URGENT: verify your mailbox password (MailShield synthetic test)",
    },
    { name: "Message-ID", value: "<live-agent-check@example.com>" },
  ];
  const body =
    "Your mailbox will be suspended within 24 hours. Verify your password immediately at https://example.com/ and review the attached invoice.";
  const raw = Buffer.from(
    [...header.map((item) => `${item.name}: ${item.value}`), "", body, ""].join(
      "\r\n",
    ),
  );
  const headers = captureHeaders(header);
  const context: Omit<InvestigationContext, "priorStages" | "recordEvent"> = {
    playbook: PHISHING_PLAYBOOK,
    email: {
      id: "live-agent-check",
      source: "EML_UPLOAD",
      sender: "IT Support <it-support@example.com>",
      replyTo: "helpdesk@example.org",
      recipients: { to: ["user@example.net"] },
      subject:
        "URGENT: verify your mailbox password (MailShield synthetic test)",
      receivedAt: new Date("2026-11-30T10:00:02Z"),
      plainTextBody: body,
      links: [
        {
          url: "https://example.com/",
          visibleText: "https://mail.example.org/verify",
        },
      ],
      attachments: [
        {
          fileName: "invoice.pdf",
          mimeType: "application/pdf",
          sizeBytes: eicar.length,
          ...hashAttachment(eicar),
          gmailAttachmentId: null,
        },
      ],
      selectedHeaders: {
        messageId: "<live-agent-check@example.com>",
        authenticationResults: header[1].value,
      },
      rawHeaders: headers,
    },
    loadRaw: async () => ({
      available: true,
      source: "EML_UPLOAD",
      sha256: hashAttachment(raw).sha256,
      headers,
      bytes: raw,
    }),
    loadAttachment: async (index) => (index === 0 ? eicar : null),
    findSimilarMessages: async () => [],
  };
  return { context, raw, body, eicar };
}
