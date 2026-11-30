/**
 * Linear-time email address helpers (Phase 7 fix).
 *
 * The previous unanchored pattern /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i
 * backtracked quadratically on long values without "@": a 100,000-character
 * From header took about 6 seconds per call, which an attacker could trigger
 * in the automatic Basic Analysis just by sending an email.
 */

const ADDRESS_TOKEN = /^[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}$/i;

/**
 * The first address in a header value: the first "<local@domain>" in angle
 * brackets, otherwise the first bare address token. Original case.
 */
export function firstAddress(value: string | null | undefined) {
  if (!value || !value.includes("@")) return null;
  for (let open = value.indexOf("<"); open >= 0;) {
    const close = value.indexOf(">", open + 1);
    if (close < 0) break;
    const inner = value.slice(open + 1, close).trim();
    if (/^[^<>\s@]+@[^<>\s@]+$/.test(inner)) return inner;
    open = value.indexOf("<", open + 1);
  }
  return (
    value
      .split(/[\s<>,;:"()[\]]+/)
      .find((token) => ADDRESS_TOKEN.test(token)) ?? null
  );
}
