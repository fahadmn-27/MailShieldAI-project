import { DATA_TOOLS } from "../toolbox";
import type {
  AgentModelProvider,
  AgentSession,
  AgentStep,
  AgentToolCall,
  AgentToolSpec,
} from "../model";

/*
 * Scripted reference agent: a deterministic analyst policy that speaks the
 * same tool protocol as an LLM. It is NOT an AI model. It exists to test
 * the agent loop and its guardrails without spending API credits, and as
 * the baseline in the model comparison. It decides only from tool results.
 */

type Brief = {
  currentStage: {
    id: string;
    actions: {
      actionId: string;
      mandatory: boolean;
      notApplicableWhen: string | null;
      playbookTools: string[];
    }[];
  };
  availableTools: string[];
};
type ToolReply = {
  status: string;
  reason: string | null;
  evidenceKeys: string[];
  evidence?: { key: string; observation: string }[];
  result: unknown;
};
type Observed = { key: string; observation: string; source: string | null };

const NO_ARG_TOOLS = [
  "get_email_metadata",
  "load_original_message",
  "get_user_interaction",
  "read_email_content",
  "parse_received_chain",
  "get_receiver_auth_results",
  "verify_email_authentication",
  "list_urls",
  "list_attachments",
  "get_attachment_hashes",
  "get_investigation_findings",
  "find_similar_messages",
  "record_iocs",
];

function unwrap(value: unknown): Record<string, unknown> {
  const record = (value ?? {}) as Record<string, unknown>;
  return (record.untrusted_email_data ? record.value : record) as Record<
    string,
    unknown
  >;
}

export class ScriptedAnalystProvider implements AgentModelProvider {
  readonly provider = "scripted";
  readonly model = "reference-policy-1";
  readonly rates = { input: 0, output: 0 };

  startSession(_system: string, tools: AgentToolSpec[]): AgentSession {
    void _system;
    const available = new Set(tools.map((item) => item.name));
    let brief: Brief | null = null;
    let phase = 0;
    let counter = 0;
    const replies = new Map<
      string,
      { name: string; args: unknown; reply: ToolReply }
    >();
    const outstanding = new Map<string, { name: string; args: unknown }>();
    const call = (name: string, args: unknown = {}): AgentToolCall => {
      const id = `call_${++counter}`;
      outstanding.set(id, { name, args });
      return { id, name, args };
    };
    const step = (toolCalls: AgentToolCall[], text: string): AgentStep => ({
      text,
      toolCalls,
      stop: toolCalls.length ? "tool_calls" : "end",
      usage: { inputTokens: 0, outputTokens: 0 },
    });
    const byTool = (name: string) =>
      [...replies.values()].filter((item) => item.name === name);
    const toolIdsOf = (name: string) =>
      DATA_TOOLS.find((item) => item.name === name)?.playbookTools ??
      (
        {
          submit_verdict: ["agent.classifier"],
          propose_actions: ["agent.recommender"],
          write_report: ["local.report_writer"],
        } as Record<string, string[]>
      )[name] ??
      [];

    const findings = (): Observed[] => {
      const reply = byTool("get_investigation_findings")[0]?.reply.result as
        | {
            stages?: { evidence: Observed[]; gaps: { mandatory: boolean }[] }[];
          }
        | undefined;
      return reply?.stages?.flatMap((stage) => stage.evidence) ?? [];
    };
    const mandatoryGapCount = () => {
      const reply = byTool("get_investigation_findings")[0]?.reply.result as
        { stages?: { gaps: { mandatory: boolean }[] }[] } | undefined;
      return (
        reply?.stages
          ?.flatMap((stage) => stage.gaps)
          .filter((gap) => gap.mandatory).length ?? 0
      );
    };

    return {
      next: async ({ userText, toolResults }) => {
        for (const result of toolResults ?? []) {
          const sent = outstanding.get(result.callId);
          if (!sent) continue;
          let reply: ToolReply;
          try {
            reply = JSON.parse(result.content) as ToolReply;
          } catch {
            reply = {
              status: "ERROR",
              reason: "TOOL_ERROR",
              evidenceKeys: [],
              result: null,
            };
          }
          replies.set(result.callId, { ...sent, reply });
        }
        if (userText) brief = JSON.parse(userText) as Brief;
        if (!brief) return step([], "No brief.");
        const stageId = brief.currentStage.id;

        if (phase === 0) {
          phase = 1;
          const calls = NO_ARG_TOOLS.filter((name) => available.has(name)).map(
            (name) => call(name),
          );
          if (available.has("run_indicator_rules"))
            calls.push(
              call("run_indicator_rules", { category: "sender" }),
              call("run_indicator_rules", { category: "content" }),
            );
          return step(
            calls,
            `Stage ${stageId}: gathering data with the stage's listing tools.`,
          );
        }

        if (phase === 1) {
          phase = 2;
          const calls: AgentToolCall[] = [];
          const chain = unwrap(
            byTool("parse_received_chain")[0]?.reply.result,
          ) as { publicIps?: string[] };
          if (available.has("lookup_ip_reputation"))
            for (const ip of chain.publicIps ?? [])
              calls.push(call("lookup_ip_reputation", { ip }));
          const urls = unwrap(byTool("list_urls")[0]?.reply.result) as {
            urls?: { id: string }[];
          };
          for (const url of urls.urls ?? []) {
            if (available.has("inspect_url"))
              calls.push(call("inspect_url", { urlId: url.id }));
            if (available.has("check_url_reputation"))
              calls.push(call("check_url_reputation", { urlId: url.id }));
          }
          const files = unwrap(byTool("list_attachments")[0]?.reply.result) as {
            attachments?: { id: string }[];
          };
          for (const file of files.attachments ?? []) {
            if (available.has("static_scan_attachment"))
              calls.push(
                call("static_scan_attachment", { attachmentId: file.id }),
              );
            if (available.has("lookup_file_hash"))
              calls.push(call("lookup_file_hash", { attachmentId: file.id }));
            if (available.has("submit_to_sandbox"))
              calls.push(call("submit_to_sandbox", { attachmentId: file.id }));
          }
          if (available.has("submit_verdict")) {
            const evidence = findings();
            const malicious = evidence.filter(
              (item) => item.observation === "MALICIOUS",
            );
            const suspicious = evidence.filter(
              (item) => item.observation === "SUSPICIOUS",
            );
            const gaps = mandatoryGapCount();
            const unknown = evidence.filter(
              (item) => item.observation === "UNKNOWN",
            );
            const classification =
              malicious.length || suspicious.length >= 2
                ? "MALICIOUS_PHISHING"
                : gaps || suspicious.length || unknown.length
                  ? "INCONCLUSIVE"
                  : "BENIGN";
            const cited = [...malicious, ...suspicious]
              .slice(0, 10)
              .map((item) => item.key);
            calls.push(
              call("submit_verdict", {
                classification,
                confidence: malicious.length ? "HIGH" : "MEDIUM",
                rationale: `${malicious.length} malicious and ${suspicious.length} suspicious evidence item(s); ${gaps} mandatory coverage gap(s).`,
                evidenceRefs: cited.length
                  ? cited
                  : evidence.slice(0, 3).map((item) => item.key),
              }),
            );
            calls.push(
              call("propose_actions", {
                actions:
                  classification === "MALICIOUS_PHISHING"
                    ? [
                        {
                          type: "QUARANTINE_MESSAGE",
                          target: "this email",
                          reason: "Confirmed phishing indicators.",
                          evidenceRefs: cited.slice(0, 3),
                        },
                        {
                          type: "NOTIFY_USER",
                          target: "recipient",
                          reason: "Warn the user not to interact.",
                          evidenceRefs: cited.slice(0, 1),
                        },
                      ]
                    : classification === "INCONCLUSIVE"
                      ? [
                          {
                            type: "NOTIFY_USER",
                            target: "recipient",
                            reason:
                              "Coverage gaps remain; verify the request through a known channel before acting.",
                            evidenceRefs: [],
                          },
                        ]
                      : [
                          {
                            type: "NO_ACTION",
                            target: "this email",
                            reason:
                              "All mandatory checks completed without findings.",
                            evidenceRefs: [],
                          },
                        ],
              }),
            );
          }
          if (available.has("write_report"))
            calls.push(
              call("write_report", {
                summary: `Investigation complete with ${findings().length} evidence item(s).`,
                lessonsLearned: "Recorded by the reference policy.",
              }),
            );
          if (calls.length)
            return step(
              calls,
              `Stage ${stageId}: following up on listed indicators.`,
            );
        }

        if (phase === 2) {
          phase = 3;
          const calls = brief.currentStage.actions.map((action) => {
            const related = [...replies.values()].filter((item) =>
              toolIdsOf(item.name).some((id) =>
                action.playbookTools.includes(id),
              ),
            );
            const ok = related.filter((item) => item.reply.status === "OK");
            const listed = (name: string) =>
              byTool(name)[0] && unwrap(byTool(name)[0].reply.result);
            const urls = listed("list_urls") as { count?: number } | undefined;
            const files = listed("list_attachments") as
              { count?: number } | undefined;
            const chain = listed("parse_received_chain") as
              { publicIps?: string[] } | undefined;
            const facts: Record<string, boolean> = {
              no_urls: urls?.count === 0,
              no_attachments: files?.count === 0,
              no_public_ips:
                Array.isArray(chain?.publicIps) && chain.publicIps.length === 0,
            };
            const none = action.notApplicableWhen
              ? facts[action.notApplicableWhen]
              : false;
            const keys = [
              ...new Set(related.flatMap((item) => item.reply.evidenceKeys)),
            ];
            const observations = related.flatMap((item) =>
              (item.reply.evidence ?? []).map((entry) => entry.observation),
            );
            const failed = related.find((item) => item.reply.status !== "OK");
            if (none)
              return call("record_action", {
                actionId: action.actionId,
                outcome: "NOT_APPLICABLE",
                reason: "NONE",
                assessment: "NO_FINDING",
                summary: "Nothing to analyze for this action.",
                evidenceRefs: [],
              });
            if (!ok.length)
              return call("record_action", {
                actionId: action.actionId,
                outcome: "NOT_PERFORMED",
                reason: failed?.reply.reason ?? "TOOL_NOT_INTEGRATED",
                assessment: "INCONCLUSIVE",
                summary:
                  "The tool for this action returned no result; this is a coverage gap.",
                evidenceRefs: [],
              });
            const assessment = observations.includes("MALICIOUS")
              ? "MALICIOUS"
              : observations.includes("SUSPICIOUS")
                ? "SUSPICIOUS"
                : "NO_FINDING";
            return call("record_action", {
              actionId: action.actionId,
              outcome: "PERFORMED",
              reason: "NONE",
              assessment,
              summary: `${ok.length} tool result(s); ${keys.length} evidence key(s).`,
              evidenceRefs: keys.slice(0, 20),
            });
          });
          return step(
            calls,
            `Stage ${stageId}: recording each action from the tool results.`,
          );
        }

        phase = 4;
        const question = (
          brief.currentStage as { decisionQuestion?: string | null }
        ).decisionQuestion;
        const flagged = [...replies.values()]
          .flatMap((item) => item.reply.evidence ?? [])
          .filter((entry) =>
            ["SUSPICIOUS", "MALICIOUS"].includes(entry.observation),
          );
        const unknown = [...replies.values()].some(
          (item) => !["OK", "REJECTED"].includes(item.reply.status),
        );
        // "Are the headers authentic?" -> NO when flagged; "... found?" -> YES when flagged.
        const asksAuthentic = question?.startsWith("Are") ?? false;
        const decision = !question
          ? "NOT_APPLICABLE"
          : flagged.length
            ? asksAuthentic
              ? "NO"
              : "YES"
            : unknown
              ? "UNKNOWN"
              : asksAuthentic
                ? "YES"
                : "NO";
        return step(
          [
            call("complete_stage", {
              summary: `Stage ${stageId}: ${flagged.length} suspicious or malicious finding(s)${unknown ? "; some tools returned no result" : ""}.`,
              decision,
              nextStepRationale: flagged.length
                ? "Findings raise the suspicion score; continue to the next playbook stage."
                : "All actions recorded; continue to the next playbook stage.",
            }),
          ],
          `Decision for "${question ?? "no decision"}": ${decision}.`,
        );
      },
    };
  }
}
