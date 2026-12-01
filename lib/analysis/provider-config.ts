export type AnalysisProviderName = "openai" | "deepseek" | "anthropic";

type ProviderEnvironment = Record<string, string | undefined>;

export function selectedAnalysisProvider(
  env: ProviderEnvironment = process.env,
): AnalysisProviderName | null {
  const requested = env.AI_PROVIDER?.trim().toLowerCase();
  if (
    requested === "openai" ||
    requested === "deepseek" ||
    requested === "anthropic"
  )
    return requested;
  if (requested) return null;
  if (env.DEEPSEEK_API_KEY?.trim()) return "deepseek";
  return "openai";
}

export function analysisProviderConfigured(
  env: ProviderEnvironment = process.env,
) {
  const provider = selectedAnalysisProvider(env);
  if (provider === "deepseek")
    return Boolean(env.DEEPSEEK_API_KEY?.trim() && env.DEEPSEEK_MODEL?.trim());
  if (provider === "openai")
    return Boolean(env.OPENAI_API_KEY?.trim() && env.OPENAI_MODEL?.trim());
  // Phase 6.5: prepared, inactive until AI_PROVIDER=anthropic, a key, and a model.
  if (provider === "anthropic")
    return Boolean(
      env.ANTHROPIC_API_KEY?.trim() && env.ANTHROPIC_MODEL?.trim(),
    );
  return false;
}

export function configuredModelIdentifier(
  env: ProviderEnvironment = process.env,
) {
  const provider = selectedAnalysisProvider(env);
  if (provider === "deepseek" && env.DEEPSEEK_MODEL?.trim())
    return `deepseek/${env.DEEPSEEK_MODEL.trim()}`;
  if (provider === "openai" && env.OPENAI_MODEL?.trim())
    return `openai/${env.OPENAI_MODEL.trim()}`;
  if (provider === "anthropic" && env.ANTHROPIC_MODEL?.trim())
    return `anthropic/${env.ANTHROPIC_MODEL.trim()}`;
  return null;
}
