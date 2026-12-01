import { Microscope } from "lucide-react";
import { DeepCheckForm } from "./deep-check-form";

const VERDICT_TONE: Record<string, string> = {
  MALICIOUS: "high",
  SUSPICIOUS: "medium",
  BENIGN: "low",
  SPAM_BULK: "low",
  INCONCLUSIVE: "unknown",
};

export type DeepSummary = {
  verdict: string;
  level: string;
  score: number;
  confirmedMalicious: boolean;
  completeness: string;
} | null;

/** Deep Check: user-initiated, full-content investigation of this email. */
export function DeepCheckCard({
  emailId,
  summary,
  aiEnabled,
  disabledReason,
  inProgress = false,
  incomplete = null,
  source = "GMAIL",
  aiBlockedForSource = false,
}: {
  aiBlockedForSource?: boolean;
  /** The last Deep Check stopped before its verdict, or before its report. */
  incomplete?: "verdict" | "report" | null;
  source?: "GMAIL" | "EML_UPLOAD" | "GMAIL_ADDON";
  emailId: string;
  summary: DeepSummary;
  inProgress?: boolean;
  aiEnabled: boolean;
  disabledReason: string | null;
}) {
  return (
    <section
      className="panel tier-card tier-deep"
      aria-labelledby="deep-title"
      id="deep-check"
    >
      <div className="tier-head">
        <span className="tier-icon">
          <Microscope size={20} />
        </span>
        <div>
          <p className="eyebrow">
            YOU START IT · FULL CONTENT · THIS EMAIL ONLY
          </p>
          <h2 id="deep-title">Deep Check</h2>
        </div>
      </div>
      {summary ? (
        <>
          <div className="tier-score">
            <strong className={`tier-number ${VERDICT_TONE[summary.verdict]}`}>
              {summary.score}
            </strong>
            <div>
              <span className={`badge ${VERDICT_TONE[summary.verdict]}`}>
                {summary.verdict.replaceAll("_", " ").toLowerCase()}
              </span>
              <small>
                Risk severity · {summary.level.toLowerCase()} · completeness{" "}
                {summary.completeness.toLowerCase()}
              </small>
            </div>
          </div>
          <p>
            {summary.confirmedMalicious
              ? "Independently verified malicious evidence was found."
              : "The full investigation is below: all engines, evidence, and the unified risk assessment."}
          </p>
          {summary.verdict === "MALICIOUS" &&
            !summary.confirmedMalicious &&
            source === "GMAIL" && (
              <p className="tier-note">
                The Gmail label stays High Risk: MailShield / Malicious needs
                independently verified malicious evidence (by a live service or
                a reliable local check). Mocked or simulated evidence never
                qualifies.
              </p>
            )}
          <a className="text-link" href="#investigation">
            View the full investigation
          </a>
        </>
      ) : (
        <p>
          Basic Analysis never reads the body, links, or attachments. Run a Deep
          Check for a full investigation of this email with every engine. It
          never runs automatically.
        </p>
      )}
      {incomplete === "verdict" && !inProgress && (
        <div className="notice error" role="alert">
          <strong>The last Deep Check did not finish.</strong> It stopped before
          its verdict, so nothing on this page is a Deep Check result and the
          Gmail label stays preliminary. You can run it again.
        </div>
      )}
      {incomplete === "report" && !inProgress && (
        <p className="tier-note">
          Every security check and the verdict completed; the final report could
          not be written.
        </p>
      )}
      {inProgress && summary ? (
        <div className="notice" role="status">
          <strong>Verdict ready.</strong> Every security check and the verdict
          are complete; the final report is still being written and cannot
          change this result.{" "}
          <a className="text-link" href="#investigation">
            Follow the investigation
          </a>
        </div>
      ) : inProgress ? (
        <div className="notice" role="status">
          <strong>Deep Check in progress.</strong> The investigation runs in the
          background; its stages appear below as they finish. You can leave this
          page.{" "}
          <a className="text-link" href="#investigation">
            Follow the investigation
          </a>
        </div>
      ) : (
        <DeepCheckForm
          emailId={emailId}
          aiEnabled={aiEnabled}
          disabledReason={disabledReason}
          again={Boolean(summary)}
          source={source}
          aiBlockedForSource={aiBlockedForSource}
        />
      )}
    </section>
  );
}
