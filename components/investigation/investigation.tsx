"use client";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Info,
  Loader2,
  Lock,
  Play,
  RotateCcw,
  ShieldCheck,
  WifiOff,
  XCircle,
} from "lucide-react";
import type { RiskAssessment } from "@/lib/risk/engine";
import {
  PROVIDERS,
  errorText,
  type ActionView,
  type EngineSummaries,
  type InvestigationView,
  type Provider,
} from "@/lib/investigation/view";
import type { DemoData } from "@/lib/investigation/demo";
import { ApiError, demoApi, liveApi, type InvestigationApi } from "./api";
import { RiskDashboard } from "./risk-dashboard";
import { EngineSections } from "./engines";
import { PlaybookView } from "./playbook-view";

type Props = {
  emailId: string;
  initialRun: InvestigationView | null;
  initialRisk: RiskAssessment | null;
  engines: EngineSummaries;
  integrations: Record<string, boolean>;
  threatIntelLookupsEnabled: boolean;
  /** When set, everything runs in memory from mocked or recorded data. */
  demo?: DemoData;
  /** The recorded live run is shown as recorded, not as a new live result. */
  recorded?: boolean;
};

type Phase =
  | { kind: "idle" }
  | { kind: "starting" }
  | { kind: "polling" }
  | { kind: "stalled" }
  | { kind: "error"; code: string; retryable: boolean };

const ERROR_EXTRA: Record<string, string> = {
  REQUEST_TIMEOUT: "The server did not answer in time.",
};
const actionName = (type: string) =>
  ACTION_TEXT[type] ??
  type.charAt(0) + type.slice(1).toLowerCase().replaceAll("_", " ");
const message = (code: string) => ERROR_EXTRA[code] ?? errorText(code);
const ACTION_TEXT: Record<string, string> = {
  QUARANTINE_MESSAGE: "Quarantine the message",
  BLOCK_SENDER: "Block the sender",
  BLOCK_DOMAIN: "Block the domain",
  BLOCK_URL: "Block the link",
  BLOCK_FILE_HASH: "Block the file hash",
  BLOCK_IP: "Block the IP address",
  RESET_CREDENTIALS: "Reset credentials",
  REVOKE_SESSIONS: "Revoke sessions",
  ISOLATE_HOST: "Isolate the device",
  RUN_EDR_SCAN: "Run an endpoint scan",
};

function fingerprint(run: InvestigationView | null) {
  return run
    ? [
        run.status,
        run.currentStage,
        ...run.stages.map(
          (s) => `${s.status}:${s.attempts}:${s.evidence.length}`,
        ),
      ].join("|")
    : "";
}

export default function Investigation(props: Props) {
  const api: InvestigationApi = useMemo(
    () => (props.demo ? demoApi(props.demo) : liveApi(props.emailId)),
    [props.demo, props.emailId],
  );
  const [run, setRun] = useState(props.initialRun);
  const [risk, setRisk] = useState(props.initialRisk);
  const [phase, setPhase] = useState<Phase>(
    props.initialRun?.active ? { kind: "polling" } : { kind: "idle" },
  );
  const [lookups, setLookups] = useState(props.threatIntelLookupsEnabled);
  const [lookupsBusy, setLookupsBusy] = useState(false);
  const [allowUrlSubmission, setAllowUrlSubmission] = useState(false);
  const [allowFileUpload, setAllowFileUpload] = useState(false);
  const [confirmCancel, setConfirmCancel] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  // Advances after every poll so polling continues even when nothing changed.
  const [tick, setTick] = useState(0);
  const lastChange = useRef(0);
  const lastPrint = useRef(fingerprint(props.initialRun));

  const accept = useCallback(
    async (snapshot: {
      run: InvestigationView;
      risk?: RiskAssessment | null;
    }) => {
      const print = fingerprint(snapshot.run);
      if (print !== lastPrint.current) {
        lastPrint.current = print;
        lastChange.current = Date.now();
      }
      setRun(snapshot.run);
      if (snapshot.risk !== undefined) setRisk(snapshot.risk);
      if (!snapshot.run.active) {
        setPhase({ kind: "idle" });
        if (snapshot.risk === undefined)
          try {
            setRisk(await api.risk(props.emailId));
          } catch {
            // The assessment stays as it was; the run itself is shown.
          }
      }
    },
    [api, props.emailId],
  );

  const fail = (error: unknown) =>
    setPhase({
      kind: "error",
      code:
        error instanceof ApiError ? error.code : "PLAYBOOK_OPERATION_FAILED",
      retryable: true,
    });

  // Poll while a run is active; detect a run that stops making progress.
  useEffect(() => {
    if (phase.kind !== "polling" || !run) return;
    if (!lastChange.current) lastChange.current = Date.now();
    const timer = setTimeout(async () => {
      try {
        const snapshot = await api.get(run.runId);
        await accept(snapshot);
        if (
          snapshot.run.active &&
          Date.now() - lastChange.current > api.stallMs &&
          !["WAITING", "WAITING_RETRY"].includes(snapshot.run.status)
        )
          setPhase({ kind: "stalled" });
        else setTick((value) => value + 1);
      } catch (error) {
        fail(error);
      }
    }, api.pollMs);
    return () => clearTimeout(timer);
  }, [phase, run, api, accept, tick]);

  async function act(task: () => Promise<void>) {
    setBusy(true);
    setNotice("");
    try {
      await task();
    } catch (error) {
      fail(error);
    } finally {
      setBusy(false);
    }
  }

  const start = () =>
    act(async () => {
      setPhase({ kind: "starting" });
      lastChange.current = Date.now();
      const snapshot = await api.start({ allowUrlSubmission, allowFileUpload });
      await accept(snapshot);
      if (snapshot.run.active) setPhase({ kind: "polling" });
    });
  const cancel = () =>
    act(async () => {
      setConfirmCancel(false);
      await accept(await api.cancel(run!.runId));
      setPhase({ kind: "idle" });
      setNotice("The investigation was cancelled. Completed stages are kept.");
    });
  const resume = () =>
    act(async () => {
      lastChange.current = Date.now();
      const snapshot = await api.retry(run!.runId);
      await accept(snapshot);
      if (snapshot.run.active) setPhase({ kind: "polling" });
      setNotice("Resumed from the failed stage. Completed stages were kept.");
    });
  const keepWaiting = () => {
    lastChange.current = Date.now();
    setPhase({ kind: "polling" });
  };
  const toggleLookups = (enabled: boolean) =>
    act(async () => {
      setLookupsBusy(true);
      try {
        setLookups(await api.setLookups(enabled));
      } finally {
        setLookupsBusy(false);
      }
    });
  const decide = (action: ActionView, decision: "APPROVED" | "DECLINED") =>
    act(async () => {
      await accept(await api.decide(run!.runId, action.id, decision));
      setNotice(
        decision === "APPROVED"
          ? "Approval recorded. MailShield did not perform the action; carry it out in your mail or security tools."
          : "The recommendation was declined.",
      );
    });

  const active = Boolean(run?.active);
  const providers = (run?.providersUsed ?? []) as Provider["id"][];

  return (
    <div className="inv-root" aria-busy={phase.kind === "starting" || busy}>
      <ProvenanceBanner run={run} demo={props.demo} recorded={props.recorded} />

      <RunControls
        run={run}
        phase={phase}
        busy={busy}
        confirmCancel={confirmCancel}
        onStart={start}
        onCancel={() => setConfirmCancel(true)}
        onConfirmCancel={cancel}
        onKeepRunning={() => setConfirmCancel(false)}
        onResume={resume}
        onKeepWaiting={keepWaiting}
        onRetryPolling={() => setPhase({ kind: "polling" })}
        readOnly={Boolean(props.recorded)}
      />
      {notice && (
        <div className="notice" role="status">
          {notice}
        </div>
      )}

      <RiskDashboard risk={risk} pending={active} />
      <EngineSections
        engines={props.engines}
        run={run}
        risk={risk}
        recorded={Boolean(props.recorded)}
      />
      {run && <PlaybookView run={run} />}

      <div className="inv-grid-2">
        <ConsentControls
          lookups={lookups}
          lookupsBusy={lookupsBusy}
          onLookups={toggleLookups}
          allowUrlSubmission={allowUrlSubmission}
          allowFileUpload={allowFileUpload}
          onUrlSubmission={setAllowUrlSubmission}
          onFileUpload={setAllowFileUpload}
          integrations={props.integrations}
          locked={active}
          runConsent={run?.consent ?? null}
        />
        <RecommendedActions run={run} busy={busy} onDecide={decide} />
      </div>

      <Attribution providers={providers} />
    </div>
  );
}

/* ---------- Pieces ---------- */

function ProvenanceBanner({
  run,
  demo,
  recorded,
}: {
  run: InvestigationView | null;
  demo?: DemoData;
  recorded?: boolean;
}) {
  if (recorded)
    return (
      <div className="inv-banner recorded" role="note">
        <Info size={16} />
        <span>
          <strong>Recorded live investigation.</strong> Real DeepSeek agent and
          real security services on a synthetic email with harmless test
          indicators. Indicator findings are reconstructed from that run; the
          Behavioral AI did not run. Replayed from storage: nothing is sent
          anywhere.
        </span>
      </div>
    );
  if (demo)
    return (
      <div className="inv-banner simulated" role="note">
        <AlertTriangle size={16} />
        <span>
          <strong>Mocked data.</strong> Engine results and tool results in this
          scenario are simulated and are not real findings.
        </span>
      </div>
    );
  if (run?.simulated)
    return (
      <div className="inv-banner simulated" role="note">
        <AlertTriangle size={16} />
        <span>
          <strong>Simulated tool results.</strong> This run used a mock backend.
          Simulated results are never treated as confirmed.
        </span>
      </div>
    );
  return null;
}

function RunControls(props: {
  run: InvestigationView | null;
  phase: Phase;
  busy: boolean;
  confirmCancel: boolean;
  onStart: () => void;
  onCancel: () => void;
  onConfirmCancel: () => void;
  onKeepRunning: () => void;
  onResume: () => void;
  onKeepWaiting: () => void;
  onRetryPolling: () => void;
  /** A recorded run is replayed only; it cannot be started again. */
  readOnly: boolean;
}) {
  const { run, phase, busy } = props;
  const current = run?.stages.find((stage) => stage.id === run.currentStage);
  const waiting = run?.stages.find((stage) => stage.status === "WAITING_RETRY");
  return (
    <section className="panel inv-controls" aria-live="polite">
      <div className="inv-controls-state">
        {phase.kind === "starting" ? (
          <>
            <Loader2 size={18} className="inv-spin" />
            <div>
              <strong>Starting the investigation…</strong>
              <small>
                Taking a consent snapshot and queuing the first stage.
              </small>
            </div>
          </>
        ) : phase.kind === "error" ? (
          <>
            {phase.code === "NETWORK_ERROR" ? (
              <WifiOff size={18} />
            ) : (
              <XCircle size={18} />
            )}
            <div>
              <strong>{message(phase.code)}</strong>
              <small>
                {run?.active
                  ? "The investigation keeps running on the server. Nothing was lost."
                  : "No changes were made."}
              </small>
            </div>
          </>
        ) : phase.kind === "stalled" ? (
          <>
            <AlertTriangle size={18} />
            <div>
              <strong>This is taking longer than expected.</strong>
              <small>
                No progress was reported recently
                {current ? ` (stage: ${current.name})` : ""}. The server resumes
                interrupted runs automatically. You can keep waiting or cancel.
              </small>
            </div>
          </>
        ) : run?.active ? (
          <>
            <Loader2 size={18} className="inv-spin" />
            <div>
              <strong>
                {run.status === "WAITING" || waiting
                  ? "Paused: waiting to retry"
                  : run.status === "QUEUED"
                    ? "Queued"
                    : `Investigating: ${current?.name ?? "starting"}`}
              </strong>
              <small>
                {waiting?.nextAttemptAt
                  ? `${waiting.name} resumes automatically at ${new Date(waiting.nextAttemptAt).toLocaleTimeString("en-GB", { timeZone: "UTC" })} UTC.`
                  : `Stage ${Math.min(run.progress.done + 1, run.progress.total)} of ${run.progress.total}. You can leave this page; the investigation continues.`}
              </small>
            </div>
          </>
        ) : run?.status === "FAILED" ? (
          <>
            <XCircle size={18} />
            <div>
              <strong>The investigation stopped at a failed stage.</strong>
              <small>
                Resume continues from that stage and keeps every completed
                stage.
              </small>
            </div>
          </>
        ) : run?.status === "CANCELLED" ? (
          <>
            <Ban size={18} />
            <div>
              <strong>Cancelled.</strong>
              <small>Completed stages are kept. No verdict was produced.</small>
            </div>
          </>
        ) : run ? (
          <>
            <CheckCircle2 size={18} />
            <div>
              <strong>
                Investigation{" "}
                {run.status === "COMPLETED_WITH_GAPS"
                  ? "completed with gaps"
                  : "completed"}
              </strong>
              <small>
                {run.completedAt
                  ? `Finished ${new Date(run.completedAt).toLocaleString("en-GB", { timeZone: "UTC" })} UTC.`
                  : "Finished."}
              </small>
            </div>
          </>
        ) : (
          <>
            <ShieldCheck size={18} />
            <div>
              <strong>No investigation yet</strong>
              <small>Review the consent settings below, then start.</small>
            </div>
          </>
        )}
      </div>

      <div className="inv-controls-actions">
        {props.confirmCancel ? (
          <div
            className="inv-confirm"
            role="alertdialog"
            aria-label="Cancel investigation"
          >
            <span>Cancel this investigation? Completed stages are kept.</span>
            <button
              className="button danger"
              type="button"
              onClick={props.onConfirmCancel}
              disabled={busy}
            >
              Yes, cancel
            </button>
            <button
              className="button"
              type="button"
              onClick={props.onKeepRunning}
            >
              Keep running
            </button>
          </div>
        ) : (
          <>
            {phase.kind === "stalled" && (
              <button
                className="button"
                type="button"
                onClick={props.onKeepWaiting}
              >
                Keep waiting
              </button>
            )}
            {phase.kind === "error" && run?.active && (
              <button
                className="button"
                type="button"
                onClick={props.onRetryPolling}
              >
                <RotateCcw size={15} /> Try again
              </button>
            )}
            {run?.active && (
              <button
                className="button danger"
                type="button"
                onClick={props.onCancel}
                disabled={busy}
              >
                <Ban size={15} /> Cancel
              </button>
            )}
            {run?.status === "FAILED" && (
              <button
                className="button primary"
                type="button"
                onClick={props.onResume}
                disabled={busy}
              >
                <RotateCcw size={15} /> Resume investigation
              </button>
            )}
            {!props.readOnly &&
              !run?.active &&
              phase.kind !== "starting" &&
              run?.status !== "FAILED" && (
                <button
                  className="button primary"
                  type="button"
                  onClick={props.onStart}
                  disabled={busy}
                >
                  <Play size={15} />
                  {run ? "Run a new investigation" : "Start investigation"}
                </button>
              )}
          </>
        )}
      </div>
    </section>
  );
}

function ConsentControls(props: {
  lookups: boolean;
  lookupsBusy: boolean;
  onLookups: (value: boolean) => void;
  allowUrlSubmission: boolean;
  allowFileUpload: boolean;
  onUrlSubmission: (value: boolean) => void;
  onFileUpload: (value: boolean) => void;
  integrations: Record<string, boolean>;
  locked: boolean;
  runConsent: InvestigationView["consent"] | null;
}) {
  const sandbox = Boolean(props.integrations.anyrun);
  return (
    <section className="panel inv-section" aria-labelledby="consent-title">
      <p className="eyebrow">PRIVACY AND CONSENT</p>
      <h2 id="consent-title">What may leave MailShield</h2>
      <p className="section-caption">
        Nothing is sent to an outside service without your consent. Keys stay on
        the server. Checks you do not allow are recorded as not performed, never
        as safe.
      </p>

      <label className="inv-toggle">
        <input
          type="checkbox"
          checked={props.lookups}
          disabled={props.lookupsBusy}
          onChange={(event) => props.onLookups(event.target.checked)}
        />
        <span>
          <strong>Indicator lookups</strong>
          <small>
            Sends file hashes, sender IP addresses, and URL hashes (not the
            email) to VirusTotal, AbuseIPDB, and IPinfo. Saved to your account;
            applies to new investigations.
          </small>
        </span>
      </label>

      <fieldset className="inv-fieldset" disabled={props.locked}>
        <legend>For the next investigation only</legend>
        <label className="inv-toggle">
          <input
            type="checkbox"
            checked={props.allowUrlSubmission}
            onChange={(event) => props.onUrlSubmission(event.target.checked)}
          />
          <span>
            <strong>Private URL scanning</strong>
            <small>
              Submits full link addresses to urlscan.io as private scans. Links
              that look personal (tokens, unsubscribe, password reset) are never
              submitted.
              {!props.integrations.urlscan && " urlscan.io is not configured."}
            </small>
          </span>
        </label>
        <label className="inv-toggle">
          <input
            type="checkbox"
            checked={props.allowFileUpload}
            disabled={!sandbox}
            onChange={(event) => props.onFileUpload(event.target.checked)}
          />
          <span>
            <strong>Attachment upload to a sandbox</strong>
            <small>
              {sandbox
                ? "Uploads attachments to the ANY.RUN sandbox. Never use this for confidential files."
                : "Unavailable: no sandbox service is active (ANY.RUN is optional and inactive). Attachments are never uploaded."}
            </small>
          </span>
        </label>
        {props.allowFileUpload && (
          <p className="notice error">
            <AlertTriangle size={14} /> Uploaded files may be visible to the
            sandbox provider.
          </p>
        )}
      </fieldset>

      {props.runConsent && (
        <p className="inv-snapshot">
          <Lock size={14} /> This investigation used: lookups{" "}
          {props.runConsent.threatIntelLookups ? "on" : "off"}, URL scanning{" "}
          {props.runConsent.urlSubmission ? "on" : "off"}, attachment upload{" "}
          {props.runConsent.fileUpload ? "on" : "off"}. The agent cannot change
          these.
        </p>
      )}

      <h3>Services</h3>
      <ul className="inv-services">
        {(
          [
            ["virustotal", "VirusTotal"],
            ["urlscan", "urlscan.io"],
            ["abuseipdb", "AbuseIPDB"],
            ["ipinfo", "IPinfo Lite"],
            ["emailAuthentication", "DNS (SPF, DKIM, DMARC)"],
            ["anyrun", "ANY.RUN sandbox (optional)"],
          ] as const
        ).map(([key, name]) => (
          <li key={key}>
            <span>{name}</span>
            <span
              className={`inv-origin ${props.integrations[key] ? "live" : "unavailable"}`}
            >
              {props.integrations[key]
                ? "Configured"
                : key === "anyrun"
                  ? "Inactive"
                  : "Not configured"}
            </span>
          </li>
        ))}
      </ul>
    </section>
  );
}

function RecommendedActions({
  run,
  busy,
  onDecide,
}: {
  run: InvestigationView | null;
  busy: boolean;
  onDecide: (action: ActionView, decision: "APPROVED" | "DECLINED") => void;
}) {
  const [confirming, setConfirming] = useState<string | null>(null);
  const [understood, setUnderstood] = useState(false);
  const [showAll, setShowAll] = useState(false);
  const all = run?.recommendedActions ?? [];
  const pending = all.filter((a) => a.status === "PENDING_APPROVAL").length;
  const actions = showAll ? all : all.slice(0, 4);
  return (
    <section className="panel inv-section" aria-labelledby="actions-title">
      <p className="eyebrow">RECOMMENDED ACTIONS</p>
      <h2 id="actions-title">Response actions</h2>
      <p className="section-caption">
        Recommendations only. MailShield never deletes, blocks, or changes
        anything automatically. Approving records your decision; you carry out
        the action yourself.
      </p>
      {all.length ? (
        <ul className="inv-actions">
          {actions.map((action) => (
            <li key={action.id}>
              <div className="inv-head">
                <strong>{actionName(action.type)}</strong>
                <span
                  className={`badge ${action.status === "APPROVED" ? "low" : action.status === "DECLINED" ? "unknown" : "medium"}`}
                >
                  {action.status === "PENDING_APPROVAL"
                    ? "Awaiting your approval"
                    : action.status === "APPROVED"
                      ? "Approved · not executed"
                      : "Declined"}
                </span>
              </div>
              <code className="url-text">{action.target}</code>
              <small>{action.reason}</small>
              {action.evidenceRefs.length > 0 && (
                <small>Evidence: {action.evidenceRefs.join(", ")}</small>
              )}
              {action.status === "PENDING_APPROVAL" &&
                (confirming === action.id ? (
                  <div
                    className="inv-confirm"
                    role="alertdialog"
                    aria-label="Confirm approval"
                  >
                    <label className="inv-toggle">
                      <input
                        type="checkbox"
                        checked={understood}
                        onChange={(event) =>
                          setUnderstood(event.target.checked)
                        }
                      />
                      <span>
                        <small>
                          I understand MailShield will not perform this action
                          and that I am responsible for carrying it out.
                        </small>
                      </span>
                    </label>
                    <button
                      className="button primary"
                      type="button"
                      disabled={!understood || busy}
                      onClick={() => {
                        onDecide(action, "APPROVED");
                        setConfirming(null);
                        setUnderstood(false);
                      }}
                    >
                      Confirm approval
                    </button>
                    <button
                      className="button"
                      type="button"
                      onClick={() => {
                        setConfirming(null);
                        setUnderstood(false);
                      }}
                    >
                      Back
                    </button>
                  </div>
                ) : (
                  <div className="inv-row">
                    <button
                      className="button"
                      type="button"
                      disabled={busy || Boolean(run?.active)}
                      onClick={() => setConfirming(action.id)}
                    >
                      Approve…
                    </button>
                    <button
                      className="button"
                      type="button"
                      disabled={busy || Boolean(run?.active)}
                      onClick={() => onDecide(action, "DECLINED")}
                    >
                      Decline
                    </button>
                  </div>
                ))}
            </li>
          ))}
        </ul>
      ) : null}
      {all.length > 4 && (
        <button
          type="button"
          className="inv-link"
          aria-expanded={showAll}
          onClick={() => setShowAll(!showAll)}
        >
          {showAll
            ? "Show fewer"
            : `Show all ${all.length} recommendations (${pending} awaiting approval)`}
        </button>
      )}
      {all.length === 0 && (
        <p>
          {run?.active
            ? "Recommendations appear after the verdict stage."
            : "No actions were recommended."}
        </p>
      )}
    </section>
  );
}

function Attribution({ providers }: { providers: Provider["id"][] }) {
  if (!providers.length) return null;
  return (
    <footer className="inv-attribution" aria-label="Data providers">
      <strong>Data providers</strong>
      <ul>
        {providers.map((id) => (
          <li key={id}>
            <a
              href={PROVIDERS[id].href}
              target="_blank"
              rel="noopener noreferrer"
            >
              {PROVIDERS[id].name}
            </a>
            : {PROVIDERS[id].attribution}
          </li>
        ))}
      </ul>
    </footer>
  );
}
