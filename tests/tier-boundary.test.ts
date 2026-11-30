import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";

/*
 * Static proof that automatic (metadata-only) code cannot reach content,
 * Gmail full/raw retrieval, or AI-provider modules through its imports.
 */

const ROOT = resolve(new URL("..", import.meta.url).pathname);
const rel = (file: string) => relative(ROOT, file).replaceAll("\\", "/");

function resolveImport(from: string, spec: string) {
  let base: string | null = null;
  if (spec.startsWith("@/")) base = join(ROOT, spec.slice(2));
  else if (spec.startsWith(".")) base = resolve(dirname(from), spec);
  if (!base) return null;
  for (const candidate of [
    base,
    `${base}.ts`,
    `${base}.tsx`,
    join(base, "index.ts"),
  ])
    if (existsSync(candidate) && candidate.match(/\.tsx?$/)) return candidate;
  return null;
}

function imports(file: string) {
  const source = readFileSync(file, "utf8");
  const out = new Set<string>();
  for (const match of source.matchAll(
    /(?:import|export)\s+(?:type\s+)?(?:[^'"]*?\sfrom\s+)?["']([^"']+)["']|import\(\s*["']([^"']+)["']\s*\)/g,
  )) {
    // Type-only imports carry no runtime code.
    if (/^(?:import|export)\s+type\s/.test(match[0])) continue;
    const target = resolveImport(file, match[1] ?? match[2]);
    if (target) out.add(target);
  }
  return out;
}

function reachable(entry: string, stopAt: string[] = []) {
  const seen = new Map<string, string[]>();
  const queue: [string, string[]][] = [[join(ROOT, entry), [entry]]];
  while (queue.length) {
    const [file, path] = queue.shift()!;
    if (seen.has(rel(file))) continue;
    seen.set(rel(file), path);
    if (stopAt.includes(rel(file))) continue;
    for (const next of imports(file)) queue.push([next, [...path, rel(next)]]);
  }
  return seen;
}

const CONTENT_MODULES = [
  "lib/gmail/content-client.ts",
  "lib/gmail/parser.ts",
  "lib/raw-message.ts",
  "lib/email-content.ts",
  "lib/analysis/analyze.ts",
  "lib/analysis/provider.ts",
  "lib/deep-check/service.ts",
  "lib/playbook/agent/executor.ts",
  "lib/playbook/orchestrator.ts",
];

const AUTOMATIC_ENTRIES = [
  "app/api/gmail/pubsub/route.ts",
  "lib/gmail/monitor.ts",
  "lib/gmail/sync.ts",
  "lib/gmail/labels.ts",
  "lib/basic/service.ts",
  "lib/analysis/automatic.ts",
  "app/api/analysis/batch/route.ts",
  "app/api/gmail/import/route.ts",
  "app/api/analysis/consent/route.ts",
  // Loading the home page must not trigger or reach any content path.
  "app/page.tsx",
];

for (const entry of AUTOMATIC_ENTRIES)
  test(`automatic path ${entry} cannot import content or AI modules`, () => {
    const graph = reachable(entry);
    for (const forbidden of CONTENT_MODULES)
      assert(
        !graph.has(forbidden),
        `${forbidden} is reachable: ${graph.get(forbidden)?.join(" -> ")}`,
      );
  });

test("the maintenance worker reaches content only through the authorization-gated orchestrator", () => {
  const graph = reachable("app/api/gmail/maintenance/route.ts", [
    "lib/playbook/orchestrator.ts",
  ]);
  for (const forbidden of CONTENT_MODULES.filter(
    (item) => item !== "lib/playbook/orchestrator.ts",
  ))
    assert(
      !graph.has(forbidden),
      `${forbidden} via ${graph.get(forbidden)?.join(" -> ")}`,
    );
});

test("only the two Gmail clients may create a raw Gmail API client", () => {
  const offenders: string[] = [];
  const scan = (dir: string) => {
    for (const file of readdir(dir))
      if (
        /\.tsx?$/.test(file) &&
        /\bgmailFor\b/.test(readFileSync(file, "utf8"))
      )
        offenders.push(rel(file));
  };
  scan(join(ROOT, "lib"));
  scan(join(ROOT, "app"));
  assert.deepEqual(offenders.sort(), [
    "lib/gmail/client.ts",
    "lib/gmail/content-client.ts",
    "lib/gmail/metadata-client.ts",
  ]);
});

test("only the authorization module may enter a Deep Check", () => {
  const offenders: string[] = [];
  for (const dir of ["lib", "app", "components"])
    for (const file of readdir(join(ROOT, dir)))
      if (
        /\.tsx?$/.test(file) &&
        /enterDeepCheckUnchecked/.test(readFileSync(file, "utf8"))
      )
        offenders.push(rel(file));
  assert.deepEqual(offenders.sort(), [
    "lib/deep-check/authorization.ts",
    "lib/tier-context.ts",
  ]);
});

test("format=full and format=raw appear only in the Deep Check content client", () => {
  const offenders: string[] = [];
  for (const dir of ["lib", "app"])
    for (const file of readdir(join(ROOT, dir)))
      if (
        /\.tsx?$/.test(file) &&
        !file.includes("generated") &&
        /format:\s*["'](?:full|raw)["']/.test(readFileSync(file, "utf8"))
      )
        offenders.push(rel(file));
  assert.deepEqual(offenders, ["lib/gmail/content-client.ts"]);
});

function readdir(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) =>
    entry.isDirectory()
      ? entry.name === "generated"
        ? []
        : readdir(join(dir, entry.name))
      : [join(dir, entry.name)],
  );
}

test("no module reachable from automatic code reads snippets, raw MIME, bodies, or attachments", () => {
  const files = new Set<string>();
  for (const entry of AUTOMATIC_ENTRIES)
    for (const file of reachable(entry).keys()) files.add(file);
  files.add("app/api/gmail/maintenance/route.ts");
  const offenders: string[] = [];
  for (const file of files) {
    if (file === "lib/playbook/orchestrator.ts") continue; // authorization-gated
    if (file.startsWith("lib/generated/")) continue; // Prisma's generated types
    const source = readFileSync(join(ROOT, file), "utf8");
    const checks: [RegExp, string][] = [
      [/attachments\.get\s*\(/, "attachments.get"],
      [/format:\s*["'](?:full|raw)["']/, "format full/raw"],
      [/\bpayload\.parts\b|\.body\.data\b/, "MIME body parts"],
      [/\.snippet\b/, "snippet"],
      [/plainTextBody|extractedLinks/, "stored body or links"],
    ];
    for (const [pattern, label] of checks)
      if (pattern.test(source)) offenders.push(`${file}: ${label}`);
  }
  // The metadata sanitizer may name these fields only to drop them, and
  // the content-column omit list only to exclude them.
  assert.deepEqual(
    offenders.filter(
      (item) =>
        !item.startsWith("lib/gmail/metadata-core.ts: ") &&
        item !== "lib/email-content-core.ts: stored body or links" &&
        item !== "lib/risk/service.ts: stored body or links" &&
        // Writes null and [] for new rows; never reads them.
        item !== "lib/gmail/sync.ts: stored body or links" &&
        // Type that removes the content columns from the workspace rows.
        item !== "components/real-workspace.tsx: stored body or links",
    ),
    [],
  );
});
