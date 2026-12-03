import type { CapturedHeaders } from "@/lib/headers-core";
import { notFound, redirect } from "next/navigation";
import { DEEP_CHECK_STATE_TEXT, deepCheckState } from "@/lib/deep-check-state";
import { qualifiesForMaliciousLabel } from "@/lib/gmail/label-core";
import {
  ArrowLeft,
  Paperclip,
  Link2,
  ShieldAlert,
  BrainCircuit,
  Trash2,
} from "lucide-react";
import { auth } from "@/auth";
import { prisma } from "@/lib/db";
import type { AnalysisEmail } from "@/lib/analysis/types";
import { readEmailContentForOwner } from "@/lib/email-content";
import type { BasicResult } from "@/lib/basic/engine";
import { runDeterministicChecks } from "@/lib/analysis/deterministic";
import Link from "next/link";
import {
  analysisProviderConfigured,
  selectedAnalysisProvider,
} from "@/lib/analysis/provider-config";
import { aiApprovedForSource } from "@/lib/ai-gate";
import {
  latestPlaybookRunForEmail,
  playbookEnabled,
} from "@/lib/playbook/orchestrator";
import { computeRiskAssessment } from "@/lib/risk/service";
import { integrationStatus } from "@/lib/playbook/integrations/config";
import { presentRun, type EngineSummaries } from "@/lib/investigation/view";
import Investigation from "@/components/investigation/investigation";
import { BasicAnalysisCard } from "@/components/two-tier/basic-card";
import {
  DeepCheckCard,
  type DeepSummary,
} from "@/components/two-tier/deep-card";

export const dynamic = "force-dynamic";

function stringList(value: unknown) {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === "string")
    : [];
}

export default async function RealEmailPage({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<{ notice?: string }>;
}) {
  const session = await auth();
  if (!session?.user.id) redirect("/");
  const { id } = await params;
  const [email, user] = await Promise.all([
    prisma.storedEmail.findFirst({
      where: { id, userId: session.user.id, expiresAt: { gt: new Date() } },
      omit: { plainTextBody: true, extractedLinks: true },
      include: {
        attachments: true,
        rawMessage: { select: { id: true } },
        basicAssessments: { orderBy: { createdAt: "desc" }, take: 1 },
        gmailConnection: { select: { status: true, labelsEnabled: true } },
        playbookRuns: {
          // Finished, or with its validated verdict already published.
          where: {
            OR: [
              { status: { in: ["COMPLETED", "COMPLETED_WITH_GAPS"] } },
              { verdictAt: { not: null } },
            ],
          },
          take: 1,
          select: { id: true },
        },
        reports: {
          orderBy: { version: "desc" },
          include: {
            evidence: true,
            findings: true,
            corrections: { orderBy: { createdAt: "desc" } },
          },
        },
      },
    }),
    prisma.user.findUnique({
      where: { id: session.user.id },
      select: { analysisEnabled: true, threatIntelLookupsEnabled: true },
    }),
  ]);
  if (!email) notFound();
  const recipients = email.recipients as {
    to?: string[];
    cc?: string[];
    bcc?: string[];
  };
  // Content exists only after a Deep Check (or for an uploaded EML file); it
  // is decrypted here for its owner and never fetched by viewing the page.
  const content = await readEmailContentForOwner(session.user.id, email.id);
  const links = content?.extractedLinks ?? [];
  const headers = email.selectedHeaders as Record<string, string | null>;
  const basic = email.basicAssessments[0]?.assessment as unknown as
    BasicResult | undefined;
  const normalized: AnalysisEmail = {
    sender: email.sender,
    replyTo: email.replyTo,
    subject: email.subject,
    body: content?.plainTextBody ?? "",
    links,
    attachments: email.attachments.map((item) => ({
      fileName: item.fileName,
      mimeType: item.mimeType,
      sizeBytes: item.sizeBytes,
    })),
    headers,
  };
  const deterministic = runDeterministicChecks({
    ...normalized,
    rawHeaders: (email.rawHeaders ?? null) as CapturedHeaders | null,
  });
  const report = email.reports[0];
  const displayedFindings = report?.findings || deterministic.findings;
  const correction = report?.corrections.find((item) => !item.revertedAt);
  const notice = (await searchParams).notice;
  const aiConfigured = analysisProviderConfigured();
  // Deep Check summary: only content-analyzed assessments count.
  const riskResult = await computeRiskAssessment(
    session.user.id,
    email.id,
  ).catch(() => null);
  // Deep Check state: a summary is shown as the Deep Check result only once
  // a Deep Check reached its validated verdict (never for a run in progress
  // or one that failed before its verdict).
  const runs = await prisma.playbookRun.findMany({
    where: { storedEmailId: email.id, userId: session.user.id },
    orderBy: { createdAt: "desc" },
    take: 5,
    select: { status: true, verdictAt: true, activeKey: true },
  });
  const deepState = deepCheckState(runs, email.reports.length > 0);
  const deepRisk =
    deepState.deepChecked &&
    riskResult?.assessment.coverage === "CONTENT_ANALYZED"
      ? riskResult.assessment
      : null;
  const deepSummary: DeepSummary = deepRisk
    ? {
        verdict: deepRisk.verdict,
        level: deepRisk.level,
        score: deepRisk.score,
        confirmedMalicious: deepRisk.evidence.some(qualifiesForMaliciousLabel),
        completeness: deepRisk.completeness.level,
      }
    : null;
  const reconnect = email.gmailConnection?.status === "RECONNECT_REQUIRED";
  const activeRun = await prisma.playbookRun.findFirst({
    where: {
      storedEmailId: email.id,
      userId: session.user.id,
      activeKey: { not: null },
    },
    select: { id: true },
  });
  const deepDisabledReason =
    email.source === "GMAIL" && email.gmailConnection?.status !== "CONNECTED"
      ? "Reconnect Gmail to read this email's content."
      : null;
  const NOTICES: Record<string, { text: string; error?: boolean }> = {
    "analysis-complete": {
      text: `AI analysis completed (Deep Check) and version ${report?.version} was stored.`,
    },
    "deep-check-started": {
      text: "Deep Check started. The investigation continues in the background; this page shows each stage as it finishes.",
    },
    "deep-check-complete": {
      text: "Deep Check completed. The full investigation is below.",
    },
    "deep-check-no-ai": {
      text: "Deep Check completed without AI processing, which is off in your settings. Every other check ran.",
    },
    "deep-check-ai-failed": {
      text: "The Deep Check ran, but the AI analysis failed. You can run it again.",
      error: true,
    },
    "gmail-not-connected": {
      text: "Gmail is not connected, so this email's content cannot be read. Reconnect Gmail and try again.",
      error: true,
    },
    "gmail-integration-disabled": {
      text: "Deep Check for Gmail messages now runs in the MailShield Gmail Add-on, which reads only the email you open, after you click Deep Check. You can also upload this email as an .eml file here.",
    },
    "email-content-unavailable": {
      text: "This email's content is no longer available in Gmail.",
      error: true,
    },
    "playbook-active-limit-reached": {
      text: "You already have the maximum number of investigations running. Try again when one finishes.",
      error: true,
    },
    "playbook-daily-limit-reached": {
      text: "The daily investigation limit was reached. Try again tomorrow.",
      error: true,
    },
    "operation-failed": {
      text: "The Deep Check could not be completed. Nothing was sent anywhere. Try again.",
      error: true,
    },
    "correction-saved": {
      text: "Marked as not a threat. The original report remains unchanged.",
    },
    "correction-undone": { text: "The user correction was undone." },
  };
  const noticeEntry = notice ? NOTICES[notice] : undefined;
  // The correlated investigation is shown only where the Playbook is enabled.
  const investigation = playbookEnabled()
    ? await (async () => {
        const [run, risk] = await Promise.all([
          latestPlaybookRunForEmail(session.user.id, email.id),
          computeRiskAssessment(session.user.id, email.id).catch(() => null),
        ]);
        const engines: EngineSummaries = {
          behavioral: report
            ? {
                origin: "LIVE",
                classification: report.classification,
                aiScore: report.aiScore,
                confidence: report.confidence,
                overview: report.overview,
                evidence: report.evidence.map((item) => ({
                  label: item.label,
                  value: item.exactValue,
                })),
              }
            : null,
          indicator: {
            origin: "LOCAL",
            findings: displayedFindings.map((item) => ({
              checkId: item.checkId,
              severity: item.severity,
              explanation: item.explanation,
              supportingValue: item.supportingValue,
            })),
          },
        };
        return {
          run: run ? presentRun(run) : null,
          risk: risk?.assessment ?? null,
          engines,
        };
      })()
    : null;
  return (
    <main className="email-detail-shell">
      <Link className="back-link" href="/#emails">
        <ArrowLeft size={16} />
        All emails
      </Link>
      <div className="page-heading report-heading">
        <div>
          <p className="eyebrow">
            {email.source === "EML_UPLOAD"
              ? "EML UPLOAD"
              : email.source === "GMAIL_ADDON"
                ? "GMAIL ADD-ON"
                : "GMAIL"}{" "}
            · TWO-TIER ANALYSIS
          </p>
          <h1>{email.subject || "(No subject)"}</h1>
          <p>
            {email.sender || "Unknown sender"} ·{" "}
            {email.receivedAt?.toLocaleString("en-GB", { timeZone: "UTC" }) ||
              "Received time unavailable"}{" "}
            UTC
          </p>
        </div>
        <div className="tier-badges">
          {basic && (
            <span className="badge unknown">
              Basic: {basic.classification.replaceAll("_", " ").toLowerCase()} ·
              preliminary
            </span>
          )}
          <span
            className={`badge ${
              deepState.state === "COMPLETE" ||
              deepState.state === "VERDICT_READY"
                ? "low"
                : deepState.state === "NONE"
                  ? "unknown"
                  : "medium"
            }`}
          >
            {DEEP_CHECK_STATE_TEXT[deepState.state]}
          </span>
        </div>
      </div>
      {noticeEntry && (
        <div
          className={`notice${noticeEntry.error ? " error" : ""}`}
          role={noticeEntry.error ? "alert" : "status"}
        >
          {noticeEntry.text}
        </div>
      )}
      {reconnect && (
        <div className="notice error" role="alert">
          Gmail access expired or was revoked. Monitoring, labels, and Deep
          Checks of Gmail messages are paused.{" "}
          <a className="text-link" href="/api/gmail/connect">
            Reconnect Gmail
          </a>
        </div>
      )}
      {email.source === "GMAIL_ADDON" && !email.rawMessage && (
        <div className="notice error" role="status">
          <strong>Reduced Deep Check.</strong> {email.parseNote}
        </div>
      )}
      {email.contentTruncated && content && (
        <div className="notice error">
          This message was only partially stored. {email.parseNote}
        </div>
      )}

      <div className="tier-grid">
        <BasicAnalysisCard
          basic={basic ?? null}
          label={{
            source: email.source,
            status: email.gmailLabelStatus,
            keys: Array.isArray(email.gmailLabelKeys)
              ? (email.gmailLabelKeys as string[])
              : [],
            basis: email.gmailLabelBasis,
            enabled: Boolean(email.gmailConnection?.labelsEnabled),
          }}
        />
        <DeepCheckCard
          emailId={email.id}
          summary={deepSummary}
          inProgress={Boolean(activeRun)}
          incomplete={
            deepState.state === "INCOMPLETE"
              ? "verdict"
              : deepState.state === "DOCS_INCOMPLETE"
                ? "report"
                : null
          }
          source={email.source}
          aiEnabled={Boolean(user?.analysisEnabled) && aiConfigured}
          aiBlockedForSource={
            !aiApprovedForSource(email.source, selectedAnalysisProvider())
          }
          disabledReason={deepDisabledReason}
        />
      </div>

      <div className="action-row report-actions">
        {report ? (
          <form action={`/api/analysis/${email.id}`} method="post">
            <input type="hidden" name="mode" value="reanalyze" />
            <button
              className="button"
              type="submit"
              disabled={!user?.analysisEnabled || !aiConfigured}
            >
              <BrainCircuit size={16} />
              Re-run AI analysis only
            </button>
          </form>
        ) : (
          <span className="badge unknown">
            {email.processingStatus === "ANALYZING"
              ? "AI analysis in progress"
              : "No AI analysis yet"}
          </span>
        )}
        {report && (
          <>
            <form action={`/api/reports/${report.id}/correction`} method="post">
              <button className="button" type="submit">
                {correction
                  ? "Undo not-a-threat correction"
                  : "Mark as not a threat"}
              </button>
            </form>
            <form action={`/api/reports/${report.id}/delete`} method="post">
              <button className="button danger" type="submit">
                <Trash2 size={15} />
                Delete stored report
              </button>
            </form>
          </>
        )}
        {(email.source === "EML_UPLOAD" || email.source === "GMAIL_ADDON") && (
          <form action={`/api/eml/${email.id}/delete`} method="post">
            <button className="button danger" type="submit">
              <Trash2 size={15} />
              Delete this email from MailShield
            </button>
          </form>
        )}
      </div>

      {correction && (
        <div className="notice">
          User correction: marked as not a threat. This annotation does not
          overwrite the original report and did not retrain the model.
        </div>
      )}

      {investigation && (investigation.run || deepSummary) && (
        <div id="investigation" />
      )}
      {investigation && (investigation.run || deepSummary) && (
        <Investigation
          emailId={email.id}
          initialRun={investigation.run}
          initialRisk={investigation.risk}
          engines={investigation.engines}
          integrations={integrationStatus()}
          threatIntelLookupsEnabled={Boolean(user?.threatIntelLookupsEnabled)}
        />
      )}

      {report && (
        <>
          <section className="panel report-section report-overview">
            <div className="report-topline">
              <div>
                <p className="eyebrow">STORED ANALYSIS REPORT</p>
                <h2>{report.classification.replaceAll("_", " ")}</h2>
              </div>
              <span className={`badge ${report.severity.toLowerCase()}`}>
                {report.severity}
              </span>
            </div>
            <p>{report.overview}</p>
            <dl className="metadata">
              <dt>Confidence</dt>
              <dd>{report.confidence}</dd>
              <dt>AI assessment</dt>
              <dd>{report.aiScore} / 100</dd>
              <dt>Deterministic contribution</dt>
              <dd>{report.deterministicContribution} points</dd>
              <dt>Final displayed score</dt>
              <dd>{report.finalScore} / 100</dd>
              <dt>Status</dt>
              <dd>
                {report.humanReviewRecommended
                  ? "Human review recommended"
                  : "Completed"}
              </dd>
              <dt>Report history</dt>
              <dd>
                Version {report.version} of {email.reports.length}
              </dd>
            </dl>
            <p className="section-caption">
              The score is an estimated risk indicator, not a verified
              probability or guarantee of safety.
            </p>
          </section>
          <div className="report-grid">
            <div>
              <section className="panel report-section">
                <h2>Observed evidence</h2>
                {report.evidence.length ? (
                  report.evidence.map((item) => (
                    <div className="evidence-card" key={item.id}>
                      <strong>
                        {item.source.replaceAll("_", " ")} · {item.label}
                      </strong>
                      <code className="url-text">{item.exactValue}</code>
                    </div>
                  ))
                ) : (
                  <p>No evidence items were returned.</p>
                )}
              </section>
              <section className="panel report-section">
                <h2>AI interpretations</h2>
                {stringList(report.interpretations).map((item) => (
                  <p key={item}>• {item}</p>
                ))}
                <h3>Possible attack method</h3>
                <p>{report.attackMethod}</p>
              </section>
              <section className="panel report-section">
                <h2>Suspicious locations</h2>
                {stringList(report.suspiciousLocations).length ? (
                  stringList(report.suspiciousLocations).map((item) => (
                    <p key={item}>• {item}</p>
                  ))
                ) : (
                  <p>No specific suspicious location was identified.</p>
                )}
              </section>
            </div>
            <div>
              <section className="panel report-section">
                <h2>Recommended actions</h2>
                {stringList(report.recommendedActions).map((item) => (
                  <p key={item}>• {item}</p>
                ))}
              </section>
              <section className="panel report-section limitations">
                <h2>Limitations</h2>
                {stringList(report.limitations).map((item) => (
                  <p key={item}>• {item}</p>
                ))}
              </section>
              <section className="panel report-section">
                <h2>Technical details</h2>
                <dl className="metadata">
                  <dt>Model</dt>
                  <dd>{report.modelIdentifier}</dd>
                  <dt>Prompt</dt>
                  <dd>{report.promptVersion}</dd>
                  <dt>Checks</dt>
                  <dd>{report.checkVersion}</dd>
                  <dt>Scoring</dt>
                  <dd>{report.scoringVersion}</dd>
                  <dt>Analyzed</dt>
                  <dd>
                    {report.analyzedAt.toLocaleString("en-GB", {
                      timeZone: "UTC",
                    })}{" "}
                    UTC
                  </dd>
                  <dt>Token usage</dt>
                  <dd>
                    {report.inputTokens ?? "Unknown"} input ·{" "}
                    {report.outputTokens ?? "Unknown"} output
                  </dd>
                </dl>
              </section>
            </div>
          </div>
        </>
      )}

      <div className="report-grid">
        <div>
          <section className="panel report-section">
            <h2>Message details</h2>
            <dl className="metadata">
              <dt>From</dt>
              <dd>{email.sender || "Unknown"}</dd>
              <dt>Reply-to</dt>
              <dd>{email.replyTo || "Not provided"}</dd>
              <dt>To</dt>
              <dd>{recipients.to?.join(", ") || "Not provided"}</dd>
              <dt>Cc</dt>
              <dd>{recipients.cc?.join(", ") || "None"}</dd>
              <dt>Subject</dt>
              <dd>{email.subject || "(No subject)"}</dd>
            </dl>
            <div className="safe-label">
              <ShieldAlert size={14} />
              Server-converted plain text · remote content never loaded
            </div>
            {content ? (
              <pre className="email-body">{content.plainTextBody}</pre>
            ) : (
              <p className="section-caption">
                The body has not been fetched. MailShield reads it only when you
                run a Deep Check of this email.
              </p>
            )}
          </section>
        </div>
        <div>
          <section className="panel report-section">
            <h2>Deterministic security findings</h2>
            <p className="section-caption">
              Explainable local checks, version{" "}
              {report?.checkVersion || "checks-1.0.0"}. These do not require the
              AI provider.
            </p>
            {displayedFindings.length ? (
              displayedFindings.map((item, index) => (
                <div className="evidence-card" key={`${item.checkId}-${index}`}>
                  <span className={`badge ${item.severity.toLowerCase()}`}>
                    {item.severity}
                  </span>
                  <strong>{item.checkId}</strong>
                  <p>{item.explanation}</p>
                  <code className="url-text">{item.supportingValue}</code>
                  <small>Source: {item.sourceField}</small>
                </div>
              ))
            ) : (
              <p>
                No deterministic indicator fired. This is not a guarantee that
                the message is safe.
              </p>
            )}
          </section>
          <section className="panel report-section">
            <h2>
              <Link2 size={18} /> Extracted URLs and hosts
            </h2>
            <p className="section-caption">
              Non-clickable text. MailShield did not visit these destinations.
            </p>
            {links.length ? (
              links.map((link, index) => (
                <div className="evidence-card" key={`${link.url}-${index}`}>
                  <code className="url-text">{link.url}</code>
                  {link.visibleText && (
                    <small>Visible text: {link.visibleText}</small>
                  )}
                </div>
              ))
            ) : (
              <p>No URLs extracted.</p>
            )}
            <h3>Hostnames</h3>
            {deterministic.urlHostnames.length ? (
              deterministic.urlHostnames.map((host) => (
                <code className="url-text" key={host}>
                  {host}
                </code>
              ))
            ) : (
              <p>None.</p>
            )}
            <h2 className="section-gap">
              <Paperclip size={18} /> Attachment metadata
            </h2>
            {email.attachments.length ? (
              email.attachments.map((item) => (
                <div className="attachment" key={item.id}>
                  <Paperclip size={18} />
                  <div>
                    <strong>{item.fileName}</strong>
                    <small>
                      {item.mimeType} · {item.sizeBytes.toLocaleString()} bytes
                    </small>
                  </div>
                </div>
              ))
            ) : (
              <p>No attachments.</p>
            )}
            <p className="section-caption">
              Attachment contents were not stored, opened, executed, or
              malware-scanned.
            </p>
          </section>
          <section className="panel report-section">
            <h2>Authentication-result evidence</h2>
            <dl className="metadata">
              <dt>SPF</dt>
              <dd>{deterministic.authentication.spf}</dd>
              <dt>DKIM</dt>
              <dd>{deterministic.authentication.dkim}</dd>
              <dt>DMARC</dt>
              <dd>{deterministic.authentication.dmarc}</dd>
              <dt>Message-ID</dt>
              <dd>{headers.messageId || "Unknown"}</dd>
              <dt>Return-Path</dt>
              <dd>{headers.returnPath || "Unknown"}</dd>
            </dl>
            <p className="section-caption">
              {deterministic.authentication.trustLimitation}
            </p>
          </section>
        </div>
      </div>
    </main>
  );
}
