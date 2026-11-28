/**
 * Full header capture for the Playbook header-analysis stage.
 * Headers are untrusted message content: they are stored as data only,
 * bounded in count and size, and never rendered as HTML.
 */
export const HEADER_COUNT_LIMIT = 300;
export const HEADER_VALUE_LIMIT = 16_000;
export const HEADER_TOTAL_LIMIT = 256 * 1024;

export type CapturedHeader = { name: string; value: string };
export type CapturedHeaders = {
  version: 1;
  truncated: boolean;
  headers: CapturedHeader[];
};

export function captureHeaders(
  input: { name?: string | null; value?: string | null }[] | null | undefined,
): CapturedHeaders {
  const headers: CapturedHeader[] = [];
  let truncated = false;
  let total = 0;
  for (const item of input || []) {
    const name = (item.name || "").replace(/[^\x21-\x39\x3b-\x7e]/g, "");
    if (!name) continue;
    if (headers.length >= HEADER_COUNT_LIMIT) {
      truncated = true;
      break;
    }
    let value = (item.value || "").replace(/\0/g, "");
    if (value.length > HEADER_VALUE_LIMIT) {
      value = value.slice(0, HEADER_VALUE_LIMIT);
      truncated = true;
    }
    const size = name.length + value.length;
    if (total + size > HEADER_TOTAL_LIMIT) {
      truncated = true;
      break;
    }
    total += size;
    headers.push({ name: name.slice(0, 200), value });
  }
  return { version: 1, truncated, headers };
}

/** Returns every value of a header, in message order (e.g. the Received chain). */
export function headerValues(captured: unknown, name: string): string[] {
  if (!captured || typeof captured !== "object" || !("headers" in captured))
    return [];
  const list = (captured as { headers: unknown }).headers;
  if (!Array.isArray(list)) return [];
  const wanted = name.toLowerCase();
  return list.flatMap((item) =>
    item &&
    typeof item === "object" &&
    typeof item.name === "string" &&
    typeof item.value === "string" &&
    item.name.toLowerCase() === wanted
      ? [item.value]
      : [],
  );
}
