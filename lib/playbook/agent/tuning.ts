import type { PlaybookStageDefinition } from "../definition";
import type { Indicators } from "./toolbox";

/*
 * Performance tuning for the AI Playbook Agent (Phase 6.4).
 *
 * Every optimization is a switch, so the original behaviour stays available
 * (PLAYBOOK_AGENT_TUNING=baseline) and the benchmark compares both on the
 * same scenarios. None of them changes what the agent decides:
 * - prefetch: before the agent's first model call in a stage, the backend
 *   runs that stage's local inventory tools (listing, parsing, local rules
 *   and scans). They read only data MailShield already holds for this Deep
 *   Check, contact no third party, cost nothing, and are recorded in the
 *   audit trail as SYSTEM calls. External lookups, reading the body,
 *   sandbox or URL submissions, every recorded action, every decision, and
 *   the verdict remain the agent's choices.
 * - parallelTools: independent tool calls the agent makes in one turn run
 *   concurrently (bounded); results return in the agent's order.
 * - compactContext: the model gets compact JSON, an evidence ledger instead
 *   of earlier stages' prose, and tool results without null fields.
 *   Stored evidence and the audit trail are unchanged.
 */

export type AgentTuning = {
  name: "baseline" | "optimized";
  prefetch: boolean;
  /** Maximum concurrent data-tool calls within one turn (1 = sequential). */
  parallelTools: number;
  compactContext: boolean;
};

export const BASELINE_TUNING: AgentTuning = {
  name: "baseline",
  prefetch: false,
  parallelTools: 1,
  compactContext: false,
};

export const OPTIMIZED_TUNING: AgentTuning = {
  name: "optimized",
  prefetch: true,
  parallelTools: 4,
  compactContext: true,
};

export function configuredTuning(
  env: Record<string, string | undefined> = process.env,
): AgentTuning {
  return env.PLAYBOOK_AGENT_TUNING?.trim().toLowerCase() === "baseline"
    ? BASELINE_TUNING
    : OPTIMIZED_TUNING;
}

/** Headers the agent asked for in the recorded live investigation. */
export const DEFAULT_HEADER_NAMES = [
  "From",
  "Reply-To",
  "Return-Path",
  "To",
  "Subject",
  "Message-ID",
  "Date",
  "Authentication-Results",
  "Received",
  "X-Originating-IP",
];

/**
 * Local, read-only inventory tools that every investigation of the stage
 * runs first. Only tools permitted in the stage are used. Tools that reach
 * a third party, read the body, or submit anything are never prefetched.
 */
export const PREFETCH_TOOLS = [
  "get_email_metadata",
  "load_original_message",
  "get_user_interaction",
  "run_indicator_rules",
  "get_headers",
  "parse_received_chain",
  "get_receiver_auth_results",
  "list_urls",
  "inspect_url",
  "list_attachments",
  "get_attachment_hashes",
  "static_scan_attachment",
  "get_investigation_findings",
  "find_similar_messages",
  "record_iocs",
] as const;

/** Tools that must never be prefetched (external, content, or submissions). */
export const NEVER_PREFETCH = [
  "read_email_content",
  "verify_email_authentication",
  "lookup_ip_reputation",
  "check_url_reputation",
  "lookup_file_hash",
  "submit_to_sandbox",
] as const;

export function prefetchPlan(
  stage: PlaybookStageDefinition,
  permitted: Set<string>,
  indicators: Indicators,
): { name: string; args: Record<string, unknown> }[] {
  void stage;
  const plan: { name: string; args: Record<string, unknown> }[] = [];
  const add = (name: string, args: Record<string, unknown> = {}) => {
    if (permitted.has(name)) plan.push({ name, args });
  };
  add("get_email_metadata");
  add("load_original_message");
  add("get_user_interaction");
  add("run_indicator_rules", { category: "sender" });
  add("run_indicator_rules", { category: "content" });
  add("get_headers", { names: DEFAULT_HEADER_NAMES });
  add("parse_received_chain");
  add("get_receiver_auth_results");
  add("list_urls");
  for (const url of indicators.urls.slice(0, 10))
    add("inspect_url", { urlId: url.id });
  add("list_attachments");
  add("get_attachment_hashes");
  for (const file of indicators.attachments.slice(0, 10))
    add("static_scan_attachment", { attachmentId: file.id });
  add("get_investigation_findings");
  add("find_similar_messages");
  add("record_iocs");
  return plan;
}

/**
 * Compact JSON for the model: drops null and undefined fields and shortens very long strings outside email content. The untrusted-data
 * wrapper (and its note) is always kept, so prompt-injection protection is
 * unchanged. Used only for what is sent to the model, never for storage.
 */
export function compactForModel(
  value: unknown,
  options: { maxString?: number; maxArray?: number } = {},
  depth = 0,
  untrustedData = false,
): unknown {
  const maxString = options.maxString ?? 600;
  const maxArray = options.maxArray ?? 25;
  if (value === null || value === undefined) return undefined;
  // Email content (inside the untrusted wrapper) is already bounded by the
  // tool and is never shortened further: it is what the agent analyzes.
  if (typeof value === "string")
    return !untrustedData && value.length > maxString
      ? `${value.slice(0, maxString)}… [${value.length - maxString} more characters omitted]`
      : value;
  if (Array.isArray(value)) {
    const items = value
      .slice(0, untrustedData ? value.length : maxArray)
      .map((item) => compactForModel(item, options, depth + 1, untrustedData))
      .filter((item) => item !== undefined);
    if (!untrustedData && value.length > maxArray)
      items.push(`[${value.length - maxArray} more items omitted]`);
    return items;
  }
  if (typeof value === "object") {
    if (depth > 8 && !untrustedData) return "[nested data omitted]";
    const inner =
      untrustedData ||
      (value as Record<string, unknown>).untrusted_email_data === true;
    const out: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value)) {
      if (key === "untrusted_email_data" || key === "note") {
        out[key] = item;
        continue;
      }
      // Empty arrays and objects are kept: "no findings" is information.
      const compact = compactForModel(item, options, depth + 1, inner);
      if (compact === undefined) continue;
      out[key] = compact;
    }
    return out;
  }
  return value;
}

/**
 * Phase 6.4 (second live benchmark): the text limits the model sees in the
 * control-tool schemas. They match the prompt's short-text rules. The
 * backend's enforced limits (toolbox schemas) are unchanged and larger, so
 * slightly longer text is still accepted instead of costing a turn.
 */
export const ADVERTISED_TEXT_LIMITS: Record<string, Record<string, number>> = {
  record_action: { summary: 200 },
  complete_stage: { summary: 300, nextStepRationale: 150 },
  submit_verdict: { rationale: 600 },
  propose_actions: { reason: 200 },
  write_report: { summary: 600, lessonsLearned: 400 },
};

/** Returns a copy of a control tool's JSON schema with the advertised limits. */
export function withAdvertisedLimits<T>(tool: string, schema: T): T {
  const limits = ADVERTISED_TEXT_LIMITS[tool];
  if (!limits) return schema;
  const copy = JSON.parse(JSON.stringify(schema));
  const visit = (node: Record<string, unknown>) => {
    const properties = node.properties as
      Record<string, Record<string, unknown>> | undefined;
    for (const [key, value] of Object.entries(properties ?? {})) {
      if (limits[key] && value.type === "string")
        value.description = `At most ${limits[key]} characters. Be brief and factual; cite evidence keys instead of restating values.`;
      if (value.type === "object") visit(value);
      if (value.type === "array" && value.items)
        visit(value.items as Record<string, unknown>);
    }
  };
  visit(copy);
  return copy;
}
