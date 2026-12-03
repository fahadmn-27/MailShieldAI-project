import { Gauge, ShieldQuestion, Tag } from "lucide-react";
import type { BasicResult } from "@/lib/basic/engine";

const TONE: Record<string, string> = {
  HIGH_RISK: "high",
  SUSPICIOUS: "medium",
  LOW_RISK: "low",
  INCONCLUSIVE: "unknown",
};
const LABEL_TEXT: Record<string, string> = {
  LOW_RISK: "MailShield / Low Risk",
  SUSPICIOUS: "MailShield / Suspicious",
  HIGH_RISK: "MailShield / High Risk",
  MALICIOUS: "MailShield / Malicious",
  INCONCLUSIVE: "MailShield / Inconclusive",
  DEEP_CHECKED: "MailShield / Deep Checked",
};
const LABEL_STATUS: Record<string, string> = {
  APPLIED: "Applied in Gmail",
  PENDING: "Waiting to be applied",
  FAILED: "Failed; retrying automatically",
  DISABLED: "Labels are off",
  PERMISSION_REQUIRED: "Gmail label permission needed",
  RECONNECT_REQUIRED: "Reconnect Gmail to resume",
  MESSAGE_GONE: "Message no longer in Gmail",
  NOT_REQUIRED: "No Gmail label (uploaded file)",
};
const readable = (value: string) => value.replaceAll("_", " ").toLowerCase();

export type LabelInfo = {
  source: "GMAIL" | "EML_UPLOAD" | "GMAIL_ADDON";
  status: string;
  keys: string[];
  basis: string | null;
  enabled: boolean;
};

/** Basic Analysis: automatic, metadata-only, preliminary. */
export function BasicAnalysisCard({
  basic,
  label,
}: {
  basic: BasicResult | null;
  label: LabelInfo;
}) {
  const warnings =
    basic?.findings.filter(
      (item) =>
        item.class === "SUSPICIOUS" || item.class === "CONFIRMED_MALICIOUS",
    ) ?? [];
  const auth = basic?.authentication;
  return (
    <section
      className="panel tier-card tier-basic"
      aria-labelledby="basic-title"
    >
      <div className="tier-head">
        <span className="tier-icon">
          <Gauge size={20} />
        </span>
        <div>
          <p className="eyebrow">AUTOMATIC · METADATA ONLY · NO AI</p>
          <h2 id="basic-title">Basic Analysis</h2>
        </div>
      </div>
      {basic ? (
        <>
          <div className="tier-score">
            <strong className={`tier-number ${TONE[basic.classification]}`}>
              {basic.score}
            </strong>
            <div>
              <span className={`badge ${TONE[basic.classification]}`}>
                {readable(basic.classification)}
              </span>
              <small>Preliminary risk severity out of 100</small>
            </div>
          </div>
          {basic.explanation.slice(0, 1).map((line) => (
            <p key={line}>{line}</p>
          ))}
          <h3>Evidence</h3>
          {warnings.length ? (
            <ul className="tier-list">
              {warnings.slice(0, 6).map((item) => (
                <li key={item.key}>
                  <span className="badge medium">Warning</span>
                  <span>
                    {item.label}
                    {item.tier === "REPORTED" && (
                      <small> · reported by the receiving server</small>
                    )}
                    {item.tier === "VERIFIED" && <small> · verified</small>}
                  </span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="section-caption">
              No metadata warning signs. This is not a confirmation of safety.
            </p>
          )}
          {auth && (
            <div className="table-wrap tier-auth">
              <table>
                <thead>
                  <tr>
                    <th>Check</th>
                    <th>Reported</th>
                    <th>Independently verified</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td>SPF</td>
                    <td>{auth.spf.reported}</td>
                    <td>{readable(auth.spf.verified)}</td>
                  </tr>
                  <tr>
                    <td>DKIM</td>
                    <td>{auth.dkim.reported}</td>
                    <td>Not verified (needs the body)</td>
                  </tr>
                  <tr>
                    <td>DMARC</td>
                    <td>{auth.dmarc.reported}</td>
                    <td>Not verified (depends on DKIM)</td>
                  </tr>
                </tbody>
              </table>
            </div>
          )}
          <details className="tier-details">
            <summary>
              <ShieldQuestion size={14} /> Coverage: what was and was not
              checked
            </summary>
            <h4>Checked</h4>
            <ul>
              {basic.checked.map((line) => (
                <li key={line}>{line}</li>
              ))}
            </ul>
            <h4>Not checked</h4>
            <ul>
              {basic.notChecked.map((line) => (
                <li key={line}>{line}</li>
              ))}
            </ul>
          </details>
        </>
      ) : (
        <p>
          {label.source === "GMAIL"
            ? "Basic Analysis runs automatically when new mail arrives. It has not run for this email yet; it retries automatically."
            : label.source === "GMAIL_ADDON"
              ? "Basic Analysis does not run for emails sent with the Gmail add-on; they are analyzed only in a Deep Check you authorize. See the Deep Check for this email."
              : "Basic Analysis runs automatically after an upload and has no result for this file yet. A Deep Check can be requested for it."}
        </p>
      )}
      <div className="tier-label">
        <Tag size={14} />
        <span>
          <strong>Gmail label:</strong>{" "}
          {label.keys.length
            ? label.keys.map((key) => LABEL_TEXT[key] ?? key).join(", ")
            : "none"}
          {" · "}
          {label.source === "GMAIL_ADDON"
            ? "No Gmail label (sent with the Gmail add-on)"
            : label.source !== "GMAIL"
              ? LABEL_STATUS.NOT_REQUIRED
              : !label.enabled
                ? LABEL_STATUS.DISABLED
                : (LABEL_STATUS[label.status] ?? readable(label.status))}
          {label.basis === "DEEP_CHECK"
            ? " · based on the Deep Check"
            : label.basis === "BASIC"
              ? " · based on Basic Analysis"
              : ""}
        </span>
      </div>
    </section>
  );
}
