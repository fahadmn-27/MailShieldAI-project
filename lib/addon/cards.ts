/*
 * Phase 6.5: Google Workspace Add-on card responses (HTTP runtime JSON).
 * Text is escaped: email-derived values are never rendered as markup.
 */
import { logScopeRequest, type ScopeRequestReason } from "./diagnostics";

const escape = (text: string) =>
  text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

export type CardButton =
  { label: string; action: string } | { label: string; openLink: string };

export function card(
  title: string,
  paragraphs: string[],
  buttons: CardButton[] = [],
  options: { subtitle?: string; replace?: boolean } = {},
) {
  const widgets: unknown[] = paragraphs.map((text) => ({
    textParagraph: { text: escape(text) },
  }));
  if (buttons.length)
    widgets.push({
      buttonList: {
        buttons: buttons.map((button) => ({
          text: button.label,
          onClick:
            "openLink" in button
              ? { openLink: { url: button.openLink } }
              : { action: { function: button.action } },
        })),
      },
    });
  const built = {
    header: {
      title,
      ...(options.subtitle ? { subtitle: options.subtitle } : {}),
    },
    sections: [{ widgets }],
  };
  return {
    action: {
      navigations: [
        options.replace ? { updateCard: built } : { pushCard: built },
      ],
    },
  };
}

/** Asks Google to show the granular consent prompt for missing scopes. */
export function requestScopes(
  scopes: string[],
  reason: ScopeRequestReason = "start",
) {
  logScopeRequest(reason, scopes);
  return { requesting_google_scopes: { scopes } };
}
