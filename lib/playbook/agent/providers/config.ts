import type { AgentModelProvider } from "../model";
import { AnthropicProvider } from "./anthropic";
import { OpenAICompatibleProvider } from "./openai-compatible";

type Env = Record<string, string | undefined>;

function rate(value: string | undefined, fallback: number | null = null) {
  if (value === undefined || value.trim() === "") return fallback;
  const parsed = Number(value);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : fallback;
}

/**
 * The Playbook Agent's provider is configured separately from the
 * Behavioral engine (AI_PROVIDER), so either can change independently.
 * Default: reuse the existing DeepSeek configuration. No provider is
 * active without an API key, so nothing is billed until a key is set.
 */
export function selectedAgentProvider(env: Env = process.env) {
  const requested =
    env.PLAYBOOK_AGENT_PROVIDER?.trim().toLowerCase() || "deepseek";
  return ["deepseek", "openai", "anthropic"].includes(requested)
    ? (requested as "deepseek" | "openai" | "anthropic")
    : null;
}

export function agentProviderConfigured(env: Env = process.env) {
  const provider = selectedAgentProvider(env);
  const model = env.PLAYBOOK_AGENT_MODEL?.trim();
  if (provider === "deepseek")
    return Boolean(
      env.DEEPSEEK_API_KEY?.trim() && (model || env.DEEPSEEK_MODEL?.trim()),
    );
  if (provider === "openai")
    return Boolean(
      env.OPENAI_API_KEY?.trim() && (model || env.OPENAI_MODEL?.trim()),
    );
  if (provider === "anthropic")
    return Boolean(env.ANTHROPIC_API_KEY?.trim() && model);
  return false;
}

export function createAgentProvider(
  env: Env = process.env,
): AgentModelProvider {
  if (!agentProviderConfigured(env)) throw new Error("AGENT_NOT_CONFIGURED");
  const provider = selectedAgentProvider(env)!;
  const override = env.PLAYBOOK_AGENT_MODEL?.trim();
  const inputRate = rate(env.PLAYBOOK_AGENT_INPUT_USD_PER_MILLION);
  const outputRate = rate(env.PLAYBOOK_AGENT_OUTPUT_USD_PER_MILLION);
  if (provider === "anthropic")
    return new AnthropicProvider(
      override!,
      env.ANTHROPIC_API_KEY!.trim(),
      { input: inputRate, output: outputRate },
      (env.PLAYBOOK_AGENT_EFFORT?.trim() as
        "low" | "medium" | "high" | undefined) || "medium",
    );
  if (provider === "openai")
    return new OpenAICompatibleProvider(
      "openai",
      override || env.OPENAI_MODEL!.trim(),
      env.OPENAI_API_KEY!.trim(),
      {
        input: inputRate ?? rate(env.OPENAI_INPUT_USD_PER_MILLION),
        output: outputRate ?? rate(env.OPENAI_OUTPUT_USD_PER_MILLION),
      },
    );
  return new OpenAICompatibleProvider(
    "deepseek",
    override || env.DEEPSEEK_MODEL!.trim(),
    env.DEEPSEEK_API_KEY!.trim(),
    {
      input: inputRate ?? rate(env.DEEPSEEK_INPUT_USD_PER_MILLION, 0.3),
      output: outputRate ?? rate(env.DEEPSEEK_OUTPUT_USD_PER_MILLION, 1.2),
      // Unset by default: cache hits are then priced as ordinary input.
      cachedInput: rate(env.DEEPSEEK_CACHED_INPUT_USD_PER_MILLION),
    },
    env.DEEPSEEK_BASE_URL?.trim() || "https://api.deepseek.com",
  );
}
