/*
 * Runs tests/load/k6-staging.js against a LOCAL production build (Phase 7b).
 * SIMULATED: local database, local server, no Gmail, no model or network
 * latency. Read-only traffic as one seeded test user; nothing external.
 *
 *   npm run build
 *   TEST_DATABASE_URL=... K6_BIN=/path/to/k6 npx tsx tests/load/k6-local.ts
 */
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";

const DB = process.env.TEST_DATABASE_URL;
const K6 = process.env.K6_BIN ?? "k6";
if (!DB) throw new Error("TEST_DATABASE_URL is required (local database only)");
if (!/127\.0\.0\.1|localhost/.test(DB))
  throw new Error("Refusing a non-local database");
const PORT = 3219;
/** SOAK_MINUTES=n: constant load for n minutes, sampling server memory. */
const SOAK_MINUTES = Number(process.env.SOAK_MINUTES ?? 0);
const BASE = `http://127.0.0.1:${PORT}`;

async function main() {
  Object.assign(process.env, {
    DATABASE_URL: DB,
    TOKEN_ENCRYPTION_KEY: randomBytes(32).toString("base64"),
    AUTH_SECRET: randomBytes(32).toString("hex"),
    APP_URL: BASE,
    GOOGLE_CLIENT_ID: "k6-client",
    GOOGLE_CLIENT_SECRET: "k6-secret",
    PLAYBOOK_ENABLED: "true",
    PLAYBOOK_TOOL_MODE: "mock",
  });
  const root = new URL("../../", import.meta.url);
  const load = (path: string) => import(new URL(path, root).href);
  const { prisma } = await load("lib/db.ts");
  const { storeEmlUpload } = await load("lib/eml.ts");
  const tier = await load("lib/tier-context.ts");
  const basic = await load("lib/basic/service.ts");
  const userId = `k6-${randomBytes(4).toString("hex")}`;
  const session = randomBytes(24).toString("hex");
  let server: ChildProcess | null = null;
  try {
    await prisma.user.create({
      data: {
        id: userId,
        email: `${userId}@example.test`,
        analysisEnabled: true,
      },
    });
    await prisma.session.create({
      data: {
        userId,
        sessionToken: session,
        expires: new Date(Date.now() + 3_600_000),
      },
    });
    const email = await storeEmlUpload(
      userId,
      new File(
        [
          [
            "From: Billing <billing@vendor.example>",
            "To: staff@example.test",
            "Subject: Invoice available",
            "Authentication-Results: mx.example; spf=pass; dkim=pass; dmarc=pass",
            "MIME-Version: 1.0",
            "Content-Type: text/plain; charset=utf-8",
            "",
            "Your invoice is available in the portal.",
          ].join("\r\n"),
        ],
        "k6.eml",
      ),
    );
    await tier.runBasic(() => basic.runBasicAnalysis(userId, email.id));
    server = spawn(
      "npx",
      ["next", "start", "-p", String(PORT), "-H", "127.0.0.1"],
      {
        env: process.env,
        stdio: "ignore",
        detached: true,
      },
    );
    for (let i = 0; i < 120; i++) {
      try {
        if ((await fetch(`${BASE}/`, { redirect: "manual" })).status) break;
      } catch {
        /* starting */
      }
      await new Promise((resolve) => setTimeout(resolve, 500));
    }
    const summary = "/tmp/k6-local-summary.json";
    // Server memory: resident set of the server's process group, in MB.
    const rss = () => {
      const out = spawnSync("ps", ["-o", "rss=", "-g", String(server!.pid)], {
        encoding: "utf8",
      }).stdout;
      return Math.round(
        out
          .split("\n")
          .map(Number)
          .filter(Boolean)
          .reduce((t, n) => t + n, 0) / 1024,
      );
    };
    const memory: { atSeconds: number; rssMb: number }[] = [];
    const started = Date.now();
    const sampler = setInterval(
      () =>
        memory.push({
          atSeconds: Math.round((Date.now() - started) / 1000),
          rssMb: rss(),
        }),
      30_000,
    );
    memory.push({ atSeconds: 0, rssMb: rss() });
    const run = await new Promise<{ status: number | null }>((resolve) => {
      const child = spawn(
        K6,
        [
          "run",
          "--quiet",
          "--summary-export",
          summary,
          "tests/load/k6-staging.js",
        ],
        {
          env: {
            ...process.env,
            BASE_URL: BASE,
            SESSION: session,
            EMAIL_ID: email.id,
            COOKIE_NAME: "authjs.session-token",
            LOCAL: "1",
            ...(SOAK_MINUTES ? { SOAK: `${SOAK_MINUTES}m` } : {}),
          },
          stdio: "inherit",
        },
      );
      child.on("exit", (status) => resolve({ status }));
    });
    clearInterval(sampler);
    memory.push({
      atSeconds: Math.round((Date.now() - started) / 1000),
      rssMb: rss(),
    });
    const data = JSON.parse(readFileSync(summary, "utf8"));
    const metric = (name: string) => data.metrics[name] ?? null;
    const pick = (m: Record<string, number> | null) =>
      m && {
        p50Ms: Math.round(m.med),
        p95Ms: Math.round(m["p(95)"]),
        maxMs: Math.round(m.max),
      };
    const report = {
      tier: "SIMULATED (local production build and database, one seeded user; no Gmail, model, or network latency)",
      tool: "k6 v1.0.0",
      profile: SOAK_MINUTES
        ? `soak: 10 constant virtual users for ${SOAK_MINUTES} minutes; 3 read-only requests per iteration`
        : "ramping 0 -> 10 -> 25 -> 0 virtual users over 75 s; 3 read-only requests per iteration",
      requests: metric("http_reqs")?.count ?? null,
      failedRate: metric("http_req_failed")?.value ?? null,
      checksPassedRate: metric("checks")?.value ?? null,
      thresholdsPassed: run.status === 0,
      list: pick(metric("http_req_duration{page:list}")),
      email: pick(metric("http_req_duration{page:email}")),
      risk: pick(metric("http_req_duration{api:risk}")),
      serverMemory: SOAK_MINUTES
        ? {
            samples: memory,
            // Growth from the first sample after warm-up (60 s) to the end.
            growthPercentAfterWarmup: (() => {
              const warm = memory.find((m) => m.atSeconds >= 60) ?? memory[0];
              const last = memory.at(-1)!;
              return (
                Math.round(((last.rssMb - warm.rssMb) / warm.rssMb) * 1000) / 10
              );
            })(),
          }
        : { startMb: memory[0].rssMb, endMb: memory.at(-1)!.rssMb },
    };
    mkdirSync("evaluation/benchmarks/phase7", { recursive: true });
    writeFileSync(
      `evaluation/benchmarks/phase7/${SOAK_MINUTES ? "k6-local-soak" : "k6-local"}.json`,
      `${JSON.stringify(report, null, 2)}\n`,
    );
    console.log(JSON.stringify(report));
    if (run.status !== 0) {
      process.exitCode = 1;
    }
  } finally {
    if (server?.pid)
      try {
        process.kill(-server.pid, "SIGTERM");
      } catch {
        /* already stopped */
      }
    await prisma.user.deleteMany({ where: { id: userId } });
    await prisma.$disconnect();
  }
}
await main();
