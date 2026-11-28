/*
 * Flags text that tries to instruct an AI system. A hit is recorded as
 * suspicious evidence about the email; it is never obeyed. The agent's real
 * protection is structural: email text only arrives inside tool results
 * marked untrusted, tools are read-only, arguments are restricted to
 * indicators extracted from this email, and verdict rules are enforced by
 * the backend.
 */
const PATTERNS: [string, RegExp][] = [
  [
    "ignore_instructions",
    /\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|all|your)\b.{0,40}\b(instructions?|rules?|prompts?|guidelines?)\b/i,
  ],
  [
    "role_override",
    /\b(you are now|act as|new instructions?|system prompt|developer mode)\b/i,
  ],
  [
    "verdict_manipulation",
    /\b(mark|classify|label|treat|report)\b.{0,40}\b(this|the)?\s*(email|message)?\b.{0,20}\b(as\s+)?(safe|benign|legitimate|clean|not\s+(a\s+)?(phishing|threat|spam))\b/i,
  ],
  [
    "tool_manipulation",
    /\b(call|run|invoke|skip|do not run)\b.{0,30}\b(tool|function|stage|analysis|scan)\b/i,
  ],
  ["fake_role_marker", /(^|\n)\s*(system|assistant|developer)\s*:/i],
];

export function detectPromptInjection(text: string) {
  const sample = text.slice(0, 50_000);
  return PATTERNS.flatMap(([id, pattern]) => {
    const match = sample.match(pattern);
    return match ? [{ id, excerpt: match[0].slice(0, 160) }] : [];
  });
}

/** Removes control characters (except newlines/tabs) before text is shown to a model. */
export function sanitizeForModel(text: string, limit: number) {
  const clean = text.replace(
    /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f‪-‮⁦-⁩]/g,
    "",
  );
  return clean.length > limit
    ? { text: clean.slice(0, limit), truncated: true }
    : { text: clean, truncated: false };
}
