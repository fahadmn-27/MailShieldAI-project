import { estimateCostMicros, type AgentModelProvider } from "./model";

/**
 * Hard spending cap for evaluation runs. Before every model call it checks
 * that the spend so far plus a per-call reserve stays under the limit, and
 * refuses the call otherwise. Costs use the provider's configured rates
 * (for DeepSeek, the conservative peak cache-miss price).
 */
export type WorstCaseReserve = {
  /** The provider's max output tokens per call (OpenAI-compatible: 4000). */
  maxOutputTokens: number;
  /**
   * Conservative characters-per-token for the request (lower = more tokens
   * assumed). JSON prompts average 3-4; 2 overestimates on purpose.
   */
  charsPerToken: number;
};

export class BudgetedProvider implements AgentModelProvider {
  spentMicros = 0;
  calls = 0;
  inputTokens = 0;
  outputTokens = 0;
  cachedInputTokens = 0;
  /** Largest reserve computed for a call that was allowed (worst-case mode). */
  largestReserveMicros = 0;
  refusedCalls = 0;
  /**
   * @param reserveMicros fixed per-call reserve, or a worst-case bound
   *   computed for each call from the request size and the output limit,
   *   so the cap holds even if a single call uses its full output limit.
   */
  constructor(
    private inner: AgentModelProvider,
    readonly limitMicros: number,
    readonly reserveMicros: number | WorstCaseReserve = 20_000,
  ) {
    if (inner.rates.input === null || inner.rates.output === null)
      throw new Error("BUDGET_REQUIRES_RATES");
  }
  get provider() {
    return this.inner.provider;
  }
  get model() {
    return this.inner.model;
  }
  get rates() {
    return this.inner.rates;
  }
  remainingMicros() {
    return this.limitMicros - this.spentMicros;
  }
  startSession(...args: Parameters<AgentModelProvider["startSession"]>) {
    const session = this.inner.startSession(...args);
    const [system, tools] = args;
    // Characters the provider receives on the next call: the system prompt,
    // tool schemas, and the whole conversation so far.
    let conversationChars = system.length + JSON.stringify(tools).length;
    return {
      next: async (input: Parameters<typeof session.next>[0]) => {
        const requestChars =
          conversationChars +
          (input.userText?.length ?? 0) +
          (input.toolResults ?? []).reduce(
            (total, item) => total + item.content.length + 100,
            0,
          );
        const reserve =
          typeof this.reserveMicros === "number"
            ? this.reserveMicros
            : Math.ceil(
                (requestChars / this.reserveMicros.charsPerToken + 200) *
                  this.rates.input! +
                  this.reserveMicros.maxOutputTokens * this.rates.output!,
              );
        if (this.spentMicros + reserve > this.limitMicros) {
          this.refusedCalls++;
          throw new Error("BUDGET_EXCEEDED");
        }
        this.largestReserveMicros = Math.max(
          this.largestReserveMicros,
          reserve,
        );
        const step = await session.next(input);
        this.calls++;
        this.inputTokens += step.usage.inputTokens;
        this.outputTokens += step.usage.outputTokens;
        this.cachedInputTokens += step.usage.cachedInputTokens ?? 0;
        this.spentMicros += estimateCostMicros(step.usage, this.rates) ?? 0;
        conversationChars =
          requestChars +
          step.text.length +
          JSON.stringify(step.toolCalls).length;
        return step;
      },
    };
  }
}
