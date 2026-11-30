/**
 * Stage output as stored in the database. The agent's turn-by-turn model text
 * and raw tool arguments can quote email content, so only the turn number,
 * the tool names, and each call's outcome are kept (Phase 6.1).
 */
export function storableOutput(output: unknown) {
  if (!output || typeof output !== "object" || Array.isArray(output))
    return output;
  const value = output as Record<string, unknown>;
  const list = (item: unknown) => (Array.isArray(item) ? item : []);
  return {
    ...value,
    ...("trace" in value
      ? {
          trace: list(value.trace).map((turn) => ({
            turn: (turn as { turn?: unknown }).turn,
            calls: (turn as { calls?: unknown }).calls,
          })),
        }
      : {}),
    ...("toolCalls" in value
      ? {
          toolCalls: list(value.toolCalls).map((call) => {
            const { args: _args, ...rest } = call as Record<string, unknown>;
            void _args;
            return rest;
          }),
        }
      : {}),
  };
}
