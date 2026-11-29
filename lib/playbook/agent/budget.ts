import { estimateCostMicros, type AgentModelProvider } from "./model";

/**
 * Hard spending cap for evaluation runs. Before every model call it checks
 * that the spend so far plus a per-call reserve stays under the limit, and
 * refuses the call otherwise. Costs use the provider's configured rates
 * (for DeepSeek, the conservative peak cache-miss price).
 */
export class BudgetedProvider implements AgentModelProvider {
  spentMicros = 0;
  calls = 0;
  inputTokens = 0;
  outputTokens = 0;
  constructor(
    private inner: AgentModelProvider,
    readonly limitMicros: number,
    readonly reserveMicros = 20_000,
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
    return {
      next: async (input: Parameters<typeof session.next>[0]) => {
        if (this.spentMicros + this.reserveMicros > this.limitMicros)
          throw new Error("BUDGET_EXCEEDED");
        const step = await session.next(input);
        this.calls++;
        this.inputTokens += step.usage.inputTokens;
        this.outputTokens += step.usage.outputTokens;
        this.spentMicros += estimateCostMicros(step.usage, this.rates) ?? 0;
        return step;
      },
    };
  }
}
