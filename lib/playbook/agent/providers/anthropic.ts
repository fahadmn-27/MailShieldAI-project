import Anthropic from "@anthropic-ai/sdk";
import type {
  AgentModelProvider,
  AgentSession,
  AgentStep,
  AgentToolSpec,
} from "../model";

type Effort = "low" | "medium" | "high" | "xhigh" | "max";

/**
 * Claude (Messages API) adapter, prepared but inactive until
 * PLAYBOOK_AGENT_PROVIDER="anthropic" and ANTHROPIC_API_KEY are set.
 * - Tools use strict schemas, so arguments always match the schema.
 * - tool_choice stays "auto" (forced tool use is rejected by current models).
 * - The full assistant content, including thinking blocks, is replayed
 *   unchanged on every turn, as the API requires.
 * - A "refusal" stop reason is surfaced; the agent treats it as a failed
 *   attempt, never as a result.
 */
export class AnthropicProvider implements AgentModelProvider {
  readonly provider = "anthropic";
  private client: Anthropic;
  constructor(
    readonly model: string,
    apiKey: string,
    readonly rates: { input: number | null; output: number | null },
    private effort: Effort = "medium",
    private maxTokens = 16_000,
    baseURL?: string,
  ) {
    this.client = new Anthropic({
      apiKey,
      maxRetries: 1,
      timeout: 60_000,
      ...(baseURL ? { baseURL } : {}),
    });
  }

  startSession(system: string, tools: AgentToolSpec[]): AgentSession {
    const messages: Anthropic.MessageParam[] = [];
    const definitions: Anthropic.Tool[] = tools.map((tool) => ({
      name: tool.name,
      description: tool.description,
      input_schema: tool.inputSchema as Anthropic.Tool.InputSchema,
      strict: true,
    }));
    return {
      next: async ({ userText, toolResults }): Promise<AgentStep> => {
        const content: Anthropic.ContentBlockParam[] = [];
        for (const result of toolResults ?? [])
          content.push({
            type: "tool_result",
            tool_use_id: result.callId,
            content: result.content,
            is_error: result.isError,
          });
        if (userText) content.push({ type: "text", text: userText });
        if (!content.length) throw new Error("AGENT_EMPTY_TURN");
        // All tool results for one assistant turn go back in a single user message.
        messages.push({ role: "user", content });
        const response = await this.client.messages.create({
          model: this.model,
          max_tokens: this.maxTokens,
          system: [
            {
              type: "text",
              text: system,
              cache_control: { type: "ephemeral" },
            },
          ],
          tools: definitions,
          tool_choice: { type: "auto" },
          output_config: { effort: this.effort },
          messages,
        });
        messages.push({ role: "assistant", content: response.content });
        const toolCalls = response.content.flatMap((block) =>
          block.type === "tool_use"
            ? [{ id: block.id, name: block.name, args: block.input as unknown }]
            : [],
        );
        const text = response.content
          .flatMap((block) => (block.type === "text" ? [block.text] : []))
          .join("\n");
        const stop =
          response.stop_reason === "refusal"
            ? "refusal"
            : response.stop_reason === "max_tokens" ||
                response.stop_reason === "model_context_window_exceeded"
              ? "max_tokens"
              : toolCalls.length
                ? "tool_calls"
                : "end";
        return {
          text,
          toolCalls,
          stop,
          usage: {
            inputTokens:
              response.usage.input_tokens +
              (response.usage.cache_read_input_tokens ?? 0) +
              (response.usage.cache_creation_input_tokens ?? 0),
            outputTokens: response.usage.output_tokens,
          },
        };
      },
    };
  }
}
