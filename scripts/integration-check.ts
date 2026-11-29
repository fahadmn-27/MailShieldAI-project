/*
 * Live check of each external integration with harmless test indicators
 * only: 8.8.8.8, example.com, and the EICAR test file's hash. Uses the real
 * MailShield clients. Keys are read from the server environment (or injected
 * by a proxy) and are never printed.
 *
 *   npx tsx scripts/integration-check.ts --only ipinfo|abuseipdb|virustotal|vt-url-id|urlscan|dns|full
 *
 * "full" runs one synthetic email through all seven stages with the
 * scripted reference agent (no LLM calls) and the live integrations.
 */
import { createHash } from "node:crypto";
import { integrationConfig } from "../lib/playbook/integrations/config";
import { requestJson } from "../lib/playbook/integrations/http";
import {
  abuseIpdbCheck,
  abuseVerdict,
  ipinfoLite,
  urlscanSubmitAndWait,
  urlscanVerdict,
  vtFileReport,
  vtUrlId,
  vtUrlReport,
  vtVerdict,
} from "../lib/playbook/integrations/services";
import {
  dohResolver,
  systemResolver,
  verifyEmailAuthentication,
} from "../lib/playbook/integrations/email-auth";
import { EICAR_SHA256 } from "../lib/playbook/tools/external";
import { captureHeaders } from "../lib/headers-core";
import { hashAttachment } from "../lib/attachment-hash";
import { PHISHING_PLAYBOOK } from "../lib/playbook/definition";
import { createAgentExecutors } from "../lib/playbook/agent/executor";
import { runInvestigationInMemory } from "../lib/playbook/agent/in-memory";
import { ScriptedAnalystProvider } from "../lib/playbook/agent/providers/scripted";
import { createLiveBackend } from "../lib/playbook/integrations/live-backend";
import {
  MemoryCache,
  MemoryRateLimiter,
} from "../lib/playbook/integrations/infra";

const only = process.argv[process.argv.indexOf("--only") + 1];
const config = integrationConfig();
const context = (service: { apiKey: string | null; baseUrl: string }) => ({
  apiKey: service.apiKey ?? "",
  baseUrl: service.baseUrl,
  timeoutMs: config.timeoutMs,
});
const print = (name: string, value: unknown) =>
  console.log(JSON.stringify({ check: name, ...(value as object) }));

const checks: Record<string, () => Promise<void>> = {
  async ipinfo() {
    const result = await ipinfoLite("8.8.8.8", context(config.ipinfo));
    print("ipinfo 8.8.8.8", {
      status: result.status,
      data: result.data,
      error: result.error,
    });
  },
  async abuseipdb() {
    const result = await abuseIpdbCheck("8.8.8.8", {
      ...context(config.abuseipdb),
      maxAgeInDays: config.abuseipdb.maxAgeInDays,
    });
    print("abuseipdb 8.8.8.8", {
      status: result.status,
      data: result.data,
      verdict: result.data
        ? abuseVerdict(result.data, config.thresholds)
        : null,
      error: result.error,
    });
  },
  async virustotal() {
    const eicar = await vtFileReport(EICAR_SHA256, context(config.virustotal));
    print("virustotal file EICAR", {
      status: eicar.status,
      stats: eicar.data,
      verdict: vtVerdict(eicar.data, config.thresholds.vtMalicious),
      error: eicar.error,
    });
    const unseen = await vtFileReport(
      createHash("sha256")
        .update(`mailshield-unseen-${Date.now()}`)
        .digest("hex"),
      context(config.virustotal),
    );
    print("virustotal file unseen", { status: unseen.status });
  },
  /** Verifies the URL identifier: the SHA-256 form must address the same object as the documented base64 form. */
  async "vt-url-id"() {
    const url = "https://www.google.com/";
    const base64 = Buffer.from(url).toString("base64url");
    const lookup = async (id: string) => {
      const response = await requestJson({
        service: "virustotal",
        url: `${config.virustotal.baseUrl}/urls/${id}`,
        headers: { "x-apikey": config.virustotal.apiKey ?? "" },
        timeoutMs: config.timeoutMs,
      });
      const data = (
        response.json as {
          data?: {
            id?: string;
            attributes?: { url?: string; last_analysis_stats?: unknown };
          };
        }
      )?.data;
      return {
        status: response.status,
        objectId: data?.id ?? null,
        url: data?.attributes?.url ?? null,
      };
    };
    const bySha = await lookup(vtUrlId(url));
    const byBase64 = await lookup(base64);
    print("virustotal url identifier", {
      url,
      ourSha256Id: vtUrlId(url),
      sha256Lookup: bySha,
      base64Lookup: byBase64,
      sameObject:
        bySha.objectId !== null && bySha.objectId === byBase64.objectId,
      objectIdEqualsOurHash: bySha.objectId === vtUrlId(url),
    });
    const report = await vtUrlReport(url, context(config.virustotal));
    print("virustotal url report", {
      status: report.status,
      verdict: vtVerdict(report.data, config.thresholds.vtMalicious),
    });
  },
  async urlscan() {
    const result = await urlscanSubmitAndWait("https://example.com/", {
      ...context(config.urlscan),
      pollBudgetMs: 60_000,
    });
    print("urlscan private scan example.com", {
      status: result.status,
      data: result.data,
      verdict:
        result.status === "OK" && result.data
          ? urlscanVerdict(result.data)
          : null,
      error: result.error,
    });
  },
  async dns() {
    const resolver =
      config.emailAuth.resolver === "doh"
        ? dohResolver(config.emailAuth.dohUrl)
        : systemResolver;
    const txt = await resolver("example.com", "TXT").catch(
      (error: { code?: string }) => ({ error: error.code }),
    );
    const dmarc = await resolver("_dmarc.example.com", "TXT").catch(
      (error: { code?: string }) => ({ error: error.code }),
    );
    print("dns records", {
      resolver: config.emailAuth.resolver,
      exampleTxt: txt,
      exampleDmarc: dmarc,
    });
    // Synthetic, unsigned message claiming example.com, "sent" from 8.8.8.8: example.com authorizes no senders.
    const raw = Buffer.from(
      "From: Test <test@example.com>\r\nTo: user@example.net\r\nSubject: MailShield synthetic test\r\nMessage-ID: <check@example.com>\r\nDate: Mon, 30 Nov 2026 10:00:00 +0000\r\n\r\nSynthetic test message.\r\n",
    );
    const verified = await verifyEmailAuthentication(
      raw,
      {
        clientIp: "8.8.8.8",
        mailFrom: "test@example.com",
        helo: "test.example.com",
      },
      resolver,
    );
    print("email authentication (synthetic example.com message)", verified);
  },
};

checks.full = async () => {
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
      value: "mx.mailshield.test; spf=fail; dkim=none; dmarc=fail",
    },
    { name: "Return-Path", value: "<test@example.com>" },
    { name: "From", value: "Billing <test@example.com>" },
    { name: "To", value: "user@example.net" },
    { name: "Subject", value: "Invoice attached (MailShield synthetic test)" },
    { name: "Message-ID", value: "<full-check@example.com>" },
  ];
  const body =
    "Please review the invoice at https://example.com/ and the attached file.";
  const raw = Buffer.from(
    [...header.map((item) => `${item.name}: ${item.value}`), "", body, ""].join(
      "\r\n",
    ),
  );
  const headers = captureHeaders(header);
  const backend = createLiveBackend({
    config,
    cache: new MemoryCache(),
    limiter: new MemoryRateLimiter(),
    userId: "integration-check",
    consent: { lookups: true, urlSubmission: true, fileUpload: false },
    resolver:
      config.emailAuth.resolver === "doh"
        ? dohResolver(config.emailAuth.dohUrl)
        : systemResolver,
  });
  const started = Date.now();
  const result = await runInvestigationInMemory(
    {
      playbook: PHISHING_PLAYBOOK,
      email: {
        id: "integration-check",
        source: "EML_UPLOAD",
        sender: "Billing <test@example.com>",
        replyTo: null,
        recipients: { to: ["user@example.net"] },
        subject: "Invoice attached (MailShield synthetic test)",
        receivedAt: new Date("2026-11-30T10:00:02Z"),
        plainTextBody: body,
        links: [{ url: "https://example.com/" }],
        attachments: [
          {
            fileName: "eicar-test.txt",
            mimeType: "text/plain",
            sizeBytes: eicar.length,
            ...hashAttachment(eicar),
            gmailAttachmentId: null,
          },
        ],
        selectedHeaders: {
          messageId: "<full-check@example.com>",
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
    },
    createAgentExecutors(
      PHISHING_PLAYBOOK.stages,
      new ScriptedAnalystProvider(),
      backend,
      { urlSubmission: true, fileUpload: false },
    ),
  );
  for (const stage of result.stages) {
    const output = stage.output as {
      toolCalls: {
        tool: string;
        status: string;
        reason?: string;
        evidenceKeys: string[];
      }[];
    };
    print(`stage ${stage.stageId}`, {
      status: stage.status,
      externalTools: output.toolCalls
        .filter((call) =>
          [
            "verify_email_authentication",
            "lookup_ip_reputation",
            "check_url_reputation",
            "lookup_file_hash",
            "submit_to_sandbox",
            "static_scan_attachment",
          ].includes(call.tool),
        )
        .map(
          (call) =>
            `${call.tool}: ${call.status}${call.reason ? ` (${call.reason})` : ""}`,
        ),
      evidence: stage.evidence
        .filter((item) => !["sender", "message_hash"].includes(item.kind))
        .map(
          (item) =>
            `${item.dedupKey} = ${item.value} [${item.observation}] via ${item.source}`,
        ),
      gaps: stage.gaps.map(
        (gap) =>
          `${gap.actionId}:${gap.reason}${gap.mandatory ? "" : " (optional)"}`,
      ),
    });
  }
  print("result", {
    agent: "scripted reference policy (not an LLM)",
    proposed: result.proposedVerdict,
    verdict: result.verdict,
    securityGaps: result.coverage.securityGaps.map(
      (gap) => `${gap.stageId}.${gap.actionId}:${gap.reason}`,
    ),
    unknownEvidence: result.coverage.unknownEvidence,
    durationMs: Date.now() - started,
  });
};

if (!checks[only]) {
  console.error(`Usage: --only ${Object.keys(checks).join("|")}`);
  process.exit(1);
}
await checks[only]();
