/*
 * Provider-independent model interface for the Playbook Agent. Each adapter
 * keeps its own native conversation (so provider-specific blocks such as
 * reasoning are replayed exactly), and exposes only tool calls, text, stop
 * reason, and token usage to the agent loop.
 */

export type JsonSchema = {
  type: "object";
  properties: Record<string, unknown>;
  required: string[];
  additionalProperties: false;
};

export type AgentToolSpec = {
  name: string;
  description: string;
  inputSchema: JsonSchema;
};

export type AgentToolCall = {
  id: string;
  name: string;
  /** Parsed JSON arguments, or null when the model sent invalid JSON. */
  args: unknown;
};

export type AgentToolResult = {
  callId: string;
  /** JSON text returned to the model. */
  content: string;
  isError: boolean;
};

export type AgentStop = "tool_calls" | "end" | "max_tokens" | "refusal";

export type AgentStep = {
  text: string;
  toolCalls: AgentToolCall[];
  stop: AgentStop;
  usage: { inputTokens: number; outputTokens: number };
};

export interface AgentSession {
  /** First call: pass the stage brief. Later calls: pass the results of the previous step's tool calls. */
  next(input: {
    userText?: string;
    toolResults?: AgentToolResult[];
  }): Promise<AgentStep>;
}

export interface AgentModelProvider {
  /** e.g. "deepseek", "anthropic", "scripted" */
  provider: string;
  model: string;
  /** USD per million tokens, for cost estimates; null when unknown. */
  rates: { input: number | null; output: number | null };
  startSession(system: string, tools: AgentToolSpec[]): AgentSession;
}

export function estimateCostMicros(
  usage: { inputTokens: number; outputTokens: number },
  rates: AgentModelProvider["rates"],
) {
  if (rates.input === null || rates.output === null) return null;
  return Math.round(
    usage.inputTokens * rates.input + usage.outputTokens * rates.output,
  );
}
