import Link from "next/link";
import { ArrowLeft } from "lucide-react";
import Investigation from "@/components/investigation/investigation";
import {
  DEMO_SCENARIOS,
  SCENARIO_INFO,
  demoData,
  type DemoScenario,
} from "@/lib/investigation/demo";

export const metadata = {
  title: "MailShield AI · Investigation demo (recorded and mocked data)",
};

/**
 * Investigation interface on recorded and mocked data only. It makes no API,
 * model, or security-service calls and needs no sign-in.
 */
export default async function InvestigationDemoPage({
  searchParams,
}: {
  searchParams: Promise<{ scenario?: string }>;
}) {
  const requested = (await searchParams).scenario;
  const scenario: DemoScenario = (DEMO_SCENARIOS as readonly string[]).includes(
    requested ?? "",
  )
    ? (requested as DemoScenario)
    : "recorded";
  const data = demoData(scenario);
  const info = SCENARIO_INFO[scenario];
  return (
    <main className="email-detail-shell" id="main-content">
      <Link className="back-link" href="/demo">
        <ArrowLeft size={16} />
        Fictional demo
      </Link>
      <div className="page-heading report-heading">
        <div>
          <p className="eyebrow">
            INVESTIGATION DEMO ·{" "}
            {info.origin === "RECORDED" ? "RECORDED DATA" : "MOCKED DATA"}
          </p>
          <h1>Correlated investigation</h1>
          <p>{info.description}</p>
        </div>
      </div>
      <nav className="inv-scenarios" aria-label="Demo scenarios">
        {DEMO_SCENARIOS.map((item) => (
          <Link
            key={item}
            href={`/demo/investigation?scenario=${item}`}
            aria-current={item === scenario ? "page" : undefined}
            className={item === scenario ? "active" : ""}
          >
            {SCENARIO_INFO[item].label}
            <small>
              {SCENARIO_INFO[item].origin === "RECORDED"
                ? "Recorded"
                : "Mocked"}
            </small>
          </Link>
        ))}
      </nav>
      <Investigation
        key={scenario}
        emailId={data.run.emailId}
        initialRun={data.run}
        initialRisk={data.risk}
        engines={data.engines}
        integrations={data.integrations}
        threatIntelLookupsEnabled={data.threatIntelLookupsEnabled}
        demo={data}
        recorded={scenario === "recorded"}
      />
    </main>
  );
}
