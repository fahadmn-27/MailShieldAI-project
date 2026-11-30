import {
  AlertTriangle,
  CheckCircle2,
  GitCompareArrows,
  HelpCircle,
  ShieldAlert,
  ShieldQuestion,
} from "lucide-react";
import type { RiskAssessment, RiskEvidence } from "@/lib/risk/engine";

const VERDICT_TEXT: Record<RiskAssessment["verdict"], string> = {
  MALICIOUS: "Malicious",
  SUSPICIOUS: "Suspicious",
  SPAM_BULK: "Spam or bulk",
  BENIGN: "Benign",
  INCONCLUSIVE: "Inconclusive",
};
const CLASS_TEXT: Record<RiskEvidence["class"], string> = {
  CONFIRMED_MALICIOUS: "Confirmed malicious",
  SUSPICIOUS: "Suspicious",
  BENIGN_SIGNAL: "Benign signal",
  NEUTRAL: "Neutral",
  UNKNOWN: "UNKNOWN",
  MISSING_CHECK: "Not performed",
};
const ENGINE_TEXT = {
  behavioral: "Behavioral AI",
  indicator: "Indicator-based",
  playbook: "AI Playbook Agent",
} as const;

export function levelClass(level: string) {
  return level === "CRITICAL" || level === "HIGH"
    ? "high"
    : level === "MEDIUM"
      ? "medium"
      : level === "LOW"
        ? "low"
        : "unknown";
}
const verdictClass = (verdict: RiskAssessment["verdict"]) =>
  verdict === "MALICIOUS"
    ? "high"
    : verdict === "SUSPICIOUS"
      ? "medium"
      : verdict === "BENIGN"
        ? "low"
        : "unknown";

function Meter({
  label,
  value,
  max,
  display,
  note,
  tone,
}: {
  label: string;
  value: number;
  max: number;
  display: string;
  note: string;
  tone: string;
}) {
  return (
    <div className="inv-meter">
      <div className="inv-meter-head">
        <span>{label}</span>
        <strong>{display}</strong>
      </div>
      <div
        className={`inv-bar ${tone}`}
        role="meter"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={max}
        aria-valuenow={value}
      >
        <span style={{ width: `${Math.min(100, (value / max) * 100)}%` }} />
      </div>
      <small>{note}</small>
    </div>
  );
}

export function RiskDashboard({
  risk,
  pending,
}: {
  risk: RiskAssessment | null;
  pending: boolean;
}) {
  if (!risk)
    return (
      <section className="panel inv-section" aria-labelledby="risk-title">
        <p className="eyebrow">UNIFIED RISK ASSESSMENT</p>
        <h2 id="risk-title">Risk assessment</h2>
        <p>
          {pending
            ? "The assessment is calculated when the investigation finishes."
            : "No assessment yet. Start an investigation to correlate all three engines."}
        </p>
      </section>
    );
  const scored = risk.evidence.filter(
    (item) =>
      item.class === "CONFIRMED_MALICIOUS" || item.class === "SUSPICIOUS",
  );
  const benign = risk.evidence.filter((item) => item.class === "BENIGN_SIGNAL");
  return (
    <section className="panel inv-section" aria-labelledby="risk-title">
      <div className="inv-head">
        <div>
          <p className="eyebrow">
            UNIFIED RISK ASSESSMENT · {risk.version}
            {risk.coverage === "METADATA_ONLY"
              ? " · METADATA ONLY (PRELIMINARY)"
              : ""}
          </p>
          <h2 id="risk-title">Risk assessment</h2>
        </div>
        {risk.humanReviewRecommended && (
          <span className="badge medium">
            <ShieldQuestion size={13} /> Human review recommended
          </span>
        )}
      </div>

      <div className="inv-risk-top">
        <div className={`inv-score ${levelClass(risk.level)}`}>
          <strong aria-label={`Risk severity ${risk.score} out of 100`}>
            {risk.score}
          </strong>
          <span>/ 100</span>
          <small>Risk severity</small>
        </div>
        <dl className="inv-facts">
          <div>
            <dt>Risk level</dt>
            <dd>
              <span className={`badge ${levelClass(risk.level)}`}>
                {risk.level}
              </span>
            </dd>
          </div>
          <div>
            <dt>Verdict</dt>
            <dd>
              <span className={`badge ${verdictClass(risk.verdict)}`}>
                {VERDICT_TEXT[risk.verdict]}
              </span>
            </dd>
          </div>
        </dl>
        <div className="inv-meters">
          <Meter
            label="Confidence"
            value={risk.confidence.score}
            max={1}
            display={`${risk.confidence.level} · ${risk.confidence.score.toFixed(2)}`}
            note="Heuristic evidence strength, not a probability of being correct. Never 100%."
            tone="primary"
          />
          <Meter
            label="Completeness"
            value={risk.completeness.score}
            max={100}
            display={`${risk.completeness.level} · ${risk.completeness.score}/100`}
            note="How many required checks produced a usable result."
            tone={
              risk.completeness.level === "COMPLETE"
                ? "low"
                : risk.completeness.level === "PARTIAL"
                  ? "medium"
                  : "high"
            }
          />
        </div>
      </div>
      <p className="section-caption">
        The score ranks how severe the evidence is. It is not the probability
        that this email is phishing. Missing or UNKNOWN checks never count as
        safe.
      </p>

      <div className="inv-grid-2">
        <div>
          <h3>
            <ShieldAlert size={16} /> Supporting evidence
          </h3>
          {scored.length ? (
            <ul className="inv-list">
              {scored.slice(0, 8).map((item) => (
                <li key={item.key}>
                  <span
                    className={`badge ${item.class === "CONFIRMED_MALICIOUS" ? "high" : "medium"}`}
                  >
                    {CLASS_TEXT[item.class]}
                  </span>
                  <div>
                    <strong>{item.label}</strong>
                    <code className="url-text">{item.value}</code>
                    <small>
                      From{" "}
                      {[
                        ...new Set(
                          item.sources.map((s) => ENGINE_TEXT[s.engine]),
                        ),
                      ].join(" + ")}
                      {item.tier ? ` · ${item.tier.toLowerCase()} source` : ""}
                      {item.simulated ? " · simulated, not confirmed" : ""}
                    </small>
                  </div>
                </li>
              ))}
            </ul>
          ) : (
            <p>No risk indicators were found.</p>
          )}
          {benign.length > 0 && (
            <>
              <h3>
                <CheckCircle2 size={16} /> Verified benign signals
              </h3>
              <p className="section-caption">
                Shown for context. They never lower the score or offset
                confirmed evidence.
              </p>
              <ul className="inv-chips">
                {benign.map((item) => (
                  <li key={item.key}>{item.label}</li>
                ))}
              </ul>
            </>
          )}
        </div>
        <div>
          <h3>
            <GitCompareArrows size={16} /> Engine disagreements
          </h3>
          {risk.conflicts.length ? (
            <ul className="inv-list">
              {risk.conflicts.map((conflict, index) => (
                <li key={index}>
                  <span
                    className={`badge ${conflict.resolved ? "low" : "medium"}`}
                  >
                    {conflict.resolved ? "Resolved" : "Unresolved"}
                  </span>
                  <div>
                    <strong>{conflict.description}</strong>
                    <small>{conflict.resolution}</small>
                  </div>
                </li>
              ))}
            </ul>
          ) : (
            <p>The engines did not contradict each other.</p>
          )}
          {(risk.completeness.missingChecks.length > 0 ||
            risk.completeness.unknownResults.length > 0) && (
            <>
              <h3>
                <HelpCircle size={16} /> Missing or unverified
              </h3>
              <ul className="inv-list compact">
                {risk.completeness.missingChecks.map((item) => (
                  <li key={item}>
                    <span className="badge unknown">Not performed</span>
                    <small>{item}</small>
                  </li>
                ))}
                {risk.completeness.unknownResults.map((item) => (
                  <li key={item}>
                    <span className="badge unknown">UNKNOWN</span>
                    <small>{item}</small>
                  </li>
                ))}
              </ul>
            </>
          )}
        </div>
      </div>

      <details className="inv-details">
        <summary>How this assessment was calculated</summary>
        <ul>
          {risk.explanation.map((line) => (
            <li key={line}>{line}</li>
          ))}
        </ul>
        <h4>Confidence factors</h4>
        <ul>
          {risk.confidence.factors.map((line) => (
            <li key={line}>{line}</li>
          ))}
        </ul>
      </details>
      {risk.userCorrection && (
        <p className="notice">
          <AlertTriangle size={14} /> You marked this email as not a threat. The
          correction is recorded but does not change the risk score.
        </p>
      )}
    </section>
  );
}
