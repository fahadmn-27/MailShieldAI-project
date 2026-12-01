/*
 * Phase 6.5: which AI providers may receive an email's content, by origin.
 *
 * Content fetched through the Gmail Add-on is Google Workspace user data
 * under Google's Limited Use rules: it may go only to providers approved for
 * that use (contractually no training on API data, documented retention).
 * Approval is an explicit configuration decision:
 *   ADDON_AI_PROVIDERS_APPROVED=anthropic        (comma-separated)
 * Empty by default: add-on Deep Checks then run without the AI engines and
 * the report says so. Content the user uploads themselves (EML) is outside
 * Google's policy and keeps the existing behaviour and consent.
 */
export function aiApprovedForSource(
  source: string | null | undefined,
  provider: string | null | undefined,
  env: Record<string, string | undefined> = process.env,
) {
  if (source !== "GMAIL_ADDON") return true;
  const approved = (env.ADDON_AI_PROVIDERS_APPROVED ?? "")
    .split(",")
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean);
  return Boolean(provider && approved.includes(provider.toLowerCase()));
}

export const AI_NOT_APPROVED_FOR_GMAIL = "AI_PROVIDER_NOT_APPROVED_FOR_GMAIL";
