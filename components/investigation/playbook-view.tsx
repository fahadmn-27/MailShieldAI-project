"use client";
import { useState } from "react";
import {
  AlertCircle,
  Ban,
  CheckCircle2,
  CircleDashed,
  CircleSlash,
  Clock3,
  FileText,
  Loader2,
  XCircle,
} from "lucide-react";
import {
  PROVENANCE_LABEL,
  PROVIDERS,
  type InvestigationView,
  type StageView,
} from "@/lib/investigation/view";

const STATUS_TEXT: Record<string, string> = {
  PENDING: "Waiting",
  RUNNING: "In progress",
  WAITING_RETRY: "Waiting to retry",
  WAITING_EXTERNAL: "Waiting for a service",
  COMPLETED: "Completed",
  COMPLETED_WITH_GAPS: "Completed with gaps",
  FAILED: "Failed",
  CANCELLED: "Cancelled",
};
function StageIcon({ status }: { status: string }) {
  switch (status) {
    case "COMPLETED":
      return <CheckCircle2 size={18} aria-hidden />;
    case "COMPLETED_WITH_GAPS":
      return <AlertCircle size={18} aria-hidden />;
    case "RUNNING":
      return <Loader2 size={18} className="inv-spin" aria-hidden />;
    case "WAITING_RETRY":
    case "WAITING_EXTERNAL":
      return <Clock3 size={18} aria-hidden />;
    case "FAILED":
      return <XCircle size={18} aria-hidden />;
    case "CANCELLED":
      return <Ban size={18} aria-hidden />;
    default:
      return <CircleDashed size={18} aria-hidden />;
  }
}
const OBSERVATION_TONE: Record<string, string> = {
  MALICIOUS: "high",
  SUSPICIOUS: "medium",
  CLEAN: "low",
  UNKNOWN: "unknown",
  OBSERVED: "unknown",
};
const DECISION_TEXT: Record<string, string> = {
  YES: "Yes: risk found",
  NO: "No risk found in this stage",
  NOT_APPLICABLE: "No decision required",
};

export function LongText({
  text,
  limit = 420,
}: {
  text: string;
  limit?: number;
}) {
  const [open, setOpen] = useState(false);
  if (text.length <= limit) return <p>{text}</p>;
  return (
    <>
      <p>{open ? text : `${text.slice(0, limit).trimEnd()}…`}</p>
      <button
        type="button"
        className="inv-link"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
      >
        {open ? "Show less" : "Show full text"}
      </button>
    </>
  );
}

function StageDetail({ stage }: { stage: StageView }) {
  return (
    <div className="inv-stage-detail" id={`stage-${stage.id}`}>
      <div className="inv-head">
        <h3>
          {stage.ordinal}. {stage.name}
        </h3>
        <span className="inv-status">
          {STATUS_TEXT[stage.status] ?? stage.status}
        </span>
      </div>
      {stage.summary && <p>{stage.summary}</p>}
      {stage.decision && (
        <p className="inv-decision">
          <strong>Decision:</strong>{" "}
          {DECISION_TEXT[stage.decision] ?? stage.decision}
        </p>
      )}
      {stage.status === "WAITING_RETRY" && stage.nextAttemptAt && (
        <p className="notice">
          Attempt {stage.attempts} of {stage.maxAttempts} failed. The next
          attempt starts automatically at{" "}
          {new Date(stage.nextAttemptAt).toLocaleTimeString("en-GB", {
            timeZone: "UTC",
          })}{" "}
          UTC.
        </p>
      )}
      {stage.errorCode && (
        <p className="notice error">
          This stage stopped with{" "}
          {stage.errorCode.replaceAll("_", " ").toLowerCase()} after{" "}
          {stage.attempts} attempt{stage.attempts === 1 ? "" : "s"}.
        </p>
      )}

      <div className="inv-grid-2">
        <div>
          <h4>Tools used</h4>
          {stage.toolUses.length ? (
            <ul className="inv-tools">
              {stage.toolUses.map((use, index) => (
                <li
                  key={`${use.tool}-${index}`}
                  className={use.status.toLowerCase()}
                >
                  <code>{use.tool}</code>
                  <span>
                    {use.status === "OK"
                      ? "Done"
                      : use.status === "REJECTED"
                        ? `Rejected${use.reason ? `: ${use.reason}` : ""}`
                        : use.status === "UNAVAILABLE"
                          ? `Not performed${use.reason ? `: ${use.reason}` : ""}`
                          : use.status === "ERROR"
                            ? "Failed"
                            : "UNKNOWN"}
                    {use.simulated ? " · simulated" : ""}
                  </span>
                </li>
              ))}
            </ul>
          ) : (
            <p>No tools have run in this stage yet.</p>
          )}
          {stage.toolsSelected.length > 0 && (
            <p className="section-caption">
              Playbook tools for this stage: {stage.toolsSelected.join(", ")}
            </p>
          )}
        </div>
        <div>
          <h4>Evidence</h4>
          {stage.evidence.length ? (
            <ul className="inv-evidence">
              {stage.evidence.map((item) => (
                <li key={item.key}>
                  <div>
                    <span
                      className={`badge ${OBSERVATION_TONE[item.observation] ?? "unknown"}`}
                    >
                      {item.observation}
                    </span>
                    <span
                      className={`inv-origin ${item.provenance.toLowerCase()}`}
                    >
                      {PROVENANCE_LABEL[item.provenance]}
                    </span>
                  </div>
                  <code className="url-text">{item.value}</code>
                  <small>
                    {item.key} · via{" "}
                    {item.providers.length
                      ? item.providers
                          .map((id) => PROVIDERS[id].name)
                          .join(" + ")
                      : item.source}
                  </small>
                </li>
              ))}
            </ul>
          ) : (
            <p>No evidence recorded in this stage.</p>
          )}
        </div>
      </div>
      {stage.gaps.length > 0 && (
        <>
          <h4>Checks not performed</h4>
          <ul className="inv-list compact">
            {stage.gaps.map((gap) => (
              <li key={`${gap.action}-${gap.reason}`}>
                <span className="badge unknown">
                  <CircleSlash size={12} /> {gap.reasonText}
                </span>
                <small>
                  {gap.action.replaceAll("_", " ")}
                  {gap.mandatory ? " (required)" : " (optional)"} ·{" "}
                  {gap.summary} Not treated as safe.
                </small>
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  );
}

export function PlaybookView({ run }: { run: InvestigationView }) {
  const focus =
    run.stages.find((stage) =>
      ["FAILED", "WAITING_RETRY", "WAITING_EXTERNAL"].includes(stage.status),
    )?.id ??
    run.currentStage ??
    "verdict";
  const [selected, setSelected] = useState<string>(focus);
  const [followed, setFollowed] = useState(true);
  // Follow the stage that needs attention until the user picks one.
  const shown = followed ? focus : selected;
  const stage = run.stages.find((item) => item.id === shown) ?? run.stages[0];
  const percent = Math.round((run.progress.done / run.progress.total) * 100);

  return (
    <section className="panel inv-section" aria-labelledby="playbook-title">
      <div className="inv-head">
        <div>
          <p className="eyebrow">PLAYBOOK INVESTIGATION · PHISHING ANALYSIS</p>
          <h2 id="playbook-title">Investigation stages</h2>
        </div>
        <span className="inv-status">
          {run.progress.done} / {run.progress.total} stages · {percent}%
        </span>
      </div>
      <div
        className="inv-bar primary"
        role="progressbar"
        aria-label="Investigation progress"
        aria-valuemin={0}
        aria-valuemax={run.progress.total}
        aria-valuenow={run.progress.done}
      >
        <span style={{ width: `${percent}%` }} />
      </div>

      <ol className="inv-stepper" aria-label="Playbook stages">
        {run.stages.map((item) => (
          <li key={item.id}>
            <button
              type="button"
              className={`inv-step ${item.status.toLowerCase()} ${item.id === stage.id ? "selected" : ""}`}
              aria-current={item.id === run.currentStage ? "step" : undefined}
              aria-pressed={item.id === stage.id}
              onClick={() => {
                setSelected(item.id);
                setFollowed(false);
              }}
            >
              <StageIcon status={item.status} />
              <span>
                <strong>{item.name}</strong>
                <small>{STATUS_TEXT[item.status] ?? item.status}</small>
              </span>
            </button>
          </li>
        ))}
      </ol>

      <StageDetail stage={stage} />

      {(run.verdictRationale || run.rejectedCalls.length > 0) && (
        <div className="inv-grid-2 inv-gap-top">
          {run.verdictRationale && (
            <div>
              <h3>Why the agent reached its verdict</h3>
              <p className="section-caption">
                The agent&apos;s submitted explanation, which must cite recorded
                evidence. Its internal reasoning is not shown.
              </p>
              <LongText text={run.verdictRationale} />
            </div>
          )}
          {run.rejectedCalls.length > 0 && (
            <div>
              <h3>Rejected agent actions</h3>
              <p className="section-caption">
                MailShield&apos;s guardrails refused these requests. Nothing
                they asked for was carried out.
              </p>
              <ul className="inv-list compact">
                {run.rejectedCalls.map((item, index) => (
                  <li key={index}>
                    <span className="badge medium">{item.reason}</span>
                    <small>
                      {item.tool} · {item.stage}
                    </small>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}

      {run.report && (
        <div className="inv-report">
          <h3>
            <FileText size={16} /> Final investigation report
          </h3>
          <LongText text={run.report.summary} limit={600} />
          {run.report.lessonsLearned && (
            <>
              <h4>Lessons learned</h4>
              <LongText text={run.report.lessonsLearned} limit={300} />
            </>
          )}
        </div>
      )}
    </section>
  );
}
