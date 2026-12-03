import { BrainCircuit, ListChecks, Workflow } from "lucide-react";
import type { RiskAssessment } from "@/lib/risk/engine";
import {
  PROVIDERS,
  type EngineSummaries,
  type InvestigationView,
} from "@/lib/investigation/view";

const ORIGIN_TEXT: Record<string, string> = {
  LIVE: "Live result",
  LOCAL: "Local analysis",
  MOCKED: "Mocked data",
  RECONSTRUCTED: "Reconstructed from recorded run",
  RECORDED: "Recorded live run",
  SIMULATED: "Simulated tools",
  NOT_RUN: "Not run",
};
export function OriginTag({ origin }: { origin: string }) {
  return (
    <span className={`inv-origin ${origin.toLowerCase()}`}>
      {ORIGIN_TEXT[origin] ?? origin}
    </span>
  );
}

function Stance({ value }: { value?: string }) {
  if (!value) return null;
  const tone =
    value === "MALICIOUS"
      ? "high"
      : value === "SUSPICIOUS"
        ? "medium"
        : value === "BENIGN"
          ? "low"
          : "unknown";
  return (
    <span className={`badge ${tone}`}>
      Stance: {value.replaceAll("_", " ")}
    </span>
  );
}

export function EngineSections({
  engines,
  run,
  risk,
  recorded,
}: {
  engines: EngineSummaries;
  run: InvestigationView | null;
  risk: RiskAssessment | null;
  recorded: boolean;
}) {
  const behavioral = engines.behavioral;
  const playbookOrigin = !run
    ? "NOT_RUN"
    : recorded
      ? "RECORDED"
      : run.simulated
        ? "SIMULATED"
        : "LIVE";
  return (
    <section aria-labelledby="engines-title" className="inv-engines-wrap">
      <div className="inv-head">
        <div>
          <p className="eyebrow">THREE INDEPENDENT ENGINES</p>
          <h2 id="engines-title">Analysis by engine</h2>
        </div>
      </div>
      <div className="inv-engines">
        <article className="panel inv-engine">
          <header>
            <BrainCircuit size={18} />
            <h3>Behavioral AI</h3>
            <OriginTag origin={behavioral ? behavioral.origin : "NOT_RUN"} />
          </header>
          {behavioral ? (
            <>
              <Stance value={risk?.engines.behavioral.stance} />
              <dl className="metadata">
                <dt>Classification</dt>
                <dd>{behavioral.classification.replaceAll("_", " ")}</dd>
                <dt>AI score</dt>
                <dd>{behavioral.aiScore} / 100</dd>
                <dt>Model confidence</dt>
                <dd>{behavioral.confidence}</dd>
              </dl>
              <p>{behavioral.overview}</p>
              {behavioral.evidence.slice(0, 4).map((item) => (
                <div className="evidence-card" key={item.label}>
                  <strong>{item.label}</strong>
                  <code className="url-text">{item.value}</code>
                </div>
              ))}
            </>
          ) : (
            <p>
              The Behavioral AI has not analyzed this email. This is a missing
              check and lowers completeness; it is not a sign of safety.
            </p>
          )}
        </article>

        <article className="panel inv-engine">
          <header>
            <ListChecks size={18} />
            <h3>Indicator-based</h3>
            <OriginTag origin={engines.indicator.origin} />
          </header>
          <Stance value={risk?.engines.indicator.stance} />
          {engines.indicator.findings.length ? (
            engines.indicator.findings.map((item) => (
              <div
                className="evidence-card"
                key={`${item.checkId}-${item.supportingValue}`}
              >
                <span className={`badge ${item.severity.toLowerCase()}`}>
                  {item.severity}
                </span>
                <strong>{item.checkId}</strong>
                <p>{item.explanation}</p>
                <code className="url-text">{item.supportingValue}</code>
              </div>
            ))
          ) : (
            <p>
              No indicator fired. Rules alone never establish that an email is
              safe.
            </p>
          )}
        </article>

        <article className="panel inv-engine">
          <header>
            <Workflow size={18} />
            <h3>AI Playbook Agent</h3>
            <OriginTag origin={playbookOrigin} />
          </header>
          <Stance value={risk?.engines.playbook.stance} />
          {run ? (
            <dl className="metadata">
              <dt>Status</dt>
              <dd>{run.status.replaceAll("_", " ").toLowerCase()}</dd>
              <dt>Verdict</dt>
              <dd>{run.verdict?.replaceAll("_", " ") ?? "Not decided yet"}</dd>
              <dt>Agent confidence</dt>
              <dd>{run.verdictConfidence ?? "Not given"}</dd>
              <dt>Stages</dt>
              <dd>
                {run.progress.done} of {run.progress.total} finished
              </dd>
              <dt>Agent</dt>
              <dd>
                {run.agent.provider
                  ? `${run.agent.provider} / ${run.agent.model}`
                  : "Local collectors (no AI)"}
              </dd>
              <dt>Security tools</dt>
              <dd>
                {/* What actually ran in this investigation, not the setting. */}
                {run.simulated || run.toolMode === "mock"
                  ? "Simulated (not real)"
                  : run.servicesUsed.length === 0
                    ? "Local tools only (no external services)"
                    : run.servicesUsed.length === 1 &&
                        run.servicesUsed[0] === "dns"
                      ? "Local tools and DNS lookups (no reputation services)"
                      : `Local tools and ${run.servicesUsed
                          .map((id) => PROVIDERS[id].name)
                          .join(", ")}`}
              </dd>
            </dl>
          ) : (
            <p>No Playbook investigation has run for this email yet.</p>
          )}
        </article>
      </div>
    </section>
  );
}
