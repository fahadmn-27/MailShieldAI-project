import OpenAI from "openai";
import type {
  AgentModelProvider,
  AgentSession,
  AgentStep,
  AgentToolSpec,
} from "../model";

type ChatMessage = OpenAI.Chat.Completions.ChatCompletionMessageParam;

/**
 * Chat Completions function-calling adapter. Used for DeepSeek (the
 * project's existing provider, via its OpenAI-compatible endpoint) and
 * OpenAI. Arguments are validated by the agent loop, not trusted here.
 */
export class OpenAICompatibleProvider implements AgentModelProvider {
  private client: OpenAI;
  constructor(
    readonly provider: "deepseek" | "openai",
    readonly model: string,
    apiKey: string,
    readonly rates: AgentModelProvider["rates"],
    baseURL?: string,
    private maxTokens = 4000,
  ) {
    this.client = new OpenAI({
      apiKey,
      ...(baseURL ? { baseURL } : {}),
      maxRetries: 1,
      timeout: 45_000,
    });
  }

  startSession(system: string, tools: AgentToolSpec[]): AgentSession {
    const messages: ChatMessage[] = [{ role: "system", content: system }];
    const functions = tools.map((tool) => ({
      type: "function" as const,
      function: {
        name: tool.name,
        description: tool.description,
        parameters: tool.inputSchema,
      },
    }));
    return {
      next: async ({ userText, toolResults }): Promise<AgentStep> => {
        if (userText) messages.push({ role: "user", content: userText });
        for (const result of toolResults ?? [])
          messages.push({
            role: "tool",
            tool_call_id: result.callId,
            content: result.content,
          });
        const response = await this.client.chat.completions.create({
          model: this.model,
          messages,
          tools: functions,
          tool_choice: "auto",
          max_tokens: this.maxTokens,
        });
        const choice = response.choices[0];
        if (!choice) throw new Error("AGENT_EMPTY_RESPONSE");
        // Replay the assistant message unchanged (including any provider
        // reasoning field) so multi-step tool use stays consistent.
        messages.push(choice.message as ChatMessage);
        const toolCalls = (choice.message.tool_calls ?? []).flatMap((call) => {
          if (call.type !== "function") return [];
          let args: unknown = null;
          try {
            args = JSON.parse(call.function.arguments || "{}");
          } catch {
            args = null;
          }
          return [{ id: call.id, name: call.function.name, args }];
        });
        const finish = choice.finish_reason;
        // Measured by length only: reasoning text is never stored or logged.
        const reasoning = (
          choice.message as { reasoning_content?: string | null }
        ).reasoning_content;
        return {
          text: choice.message.content ?? "",
          toolCalls,
          stop:
            finish === "length"
              ? "max_tokens"
              : finish === "content_filter"
                ? "refusal"
                : toolCalls.length
                  ? "tool_calls"
                  : "end",
          usage: {
            inputTokens: response.usage?.prompt_tokens ?? 0,
            outputTokens: response.usage?.completion_tokens ?? 0,
            // DeepSeek reports prompt_cache_hit_tokens; OpenAI reports
            // prompt_tokens_details.cached_tokens.
            cachedInputTokens:
              (
                response.usage as
                  { prompt_cache_hit_tokens?: number } | undefined
              )?.prompt_cache_hit_tokens ??
              response.usage?.prompt_tokens_details?.cached_tokens ??
              0,
            // Only when the provider reports it (otherwise unknown, not 0).
            ...(typeof response.usage?.completion_tokens_details
              ?.reasoning_tokens === "number"
              ? {
                  reasoningTokens:
                    response.usage.completion_tokens_details.reasoning_tokens,
                }
              : {}),
          },
          // Length only: reasoning text is never stored or logged.
          ...(reasoning ? { reasoningChars: reasoning.length } : {}),
        };
      },
    };
  }
}
