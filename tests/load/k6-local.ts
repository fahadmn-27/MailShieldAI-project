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
/**
 * MEMORY_PROFILE=1 (with SOAK_MINUTES): the server runs with the V8
 * inspector on a local port; every 60 s the harness forces two full garbage
 * collections and records process.memoryUsage() in each server process.
 * Live heap after GC separates heap expansion and caching from a leak.
 */
const MEMORY_PROFILE = process.env.MEMORY_PROFILE === "1";

type CdpResult = { result?: { value?: string } };

/** Minimal Chrome DevTools Protocol client over the inspector WebSocket. */
async function cdp(url: string) {
  const socket = new WebSocket(url);
  await new Promise((resolve, reject) => {
    const timer = setTimeout(
      () => reject(new Error("connect timed out")),
      10_000,
    );
    socket.onopen = () => {
      clearTimeout(timer);
      resolve(undefined);
    };
    socket.onerror = reject;
  });
  let id = 0;
  const pending = new Map<number, (value: unknown) => void>();
  socket.onmessage = (event) => {
    const message = JSON.parse(String(event.data));
    if (message.id && pending.has(message.id)) {
      pending.get(message.id)!(message.result);
      pending.delete(message.id);
    }
  };
  // Every call is bounded so that a busy or exiting process cannot stall the run.
  const send = (method: string, params: Record<string, unknown> = {}) =>
    new Promise<CdpResult>((resolve, reject) => {
      const next = ++id;
      const timer = setTimeout(() => {
        pending.delete(next);
        reject(new Error(`${method} timed out`));
      }, 30_000);
      pending.set(next, (value) => {
        clearTimeout(timer);
        resolve(value as CdpResult);
      });
      socket.send(JSON.stringify({ id: next, method, params }));
    });
  return {
    send,
    close: () => socket.close(),
    /** Two full GCs, then the process's own memory figures (MB). */
    async afterGc() {
      await send("HeapProfiler.enable");
      await send("HeapProfiler.collectGarbage");
      await send("HeapProfiler.collectGarbage");
      const result = await send("Runtime.evaluate", {
        expression: "JSON.stringify(process.memoryUsage())",
        returnByValue: true,
      });
      const usage = JSON.parse(result.result?.value ?? "{}") as Record<
        string,
        number
      >;
      return Object.fromEntries(
        Object.entries(usage).map(([key, value]) => [
          key,
          Math.round(value / 1e5) / 10,
        ]),
      );
    },
  };
}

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
    console.error("# seeding the local test user");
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
    console.error("# starting the local server");
    server = spawn(
      "npx",
      ["next", "start", "-p", String(PORT), "-H", "127.0.0.1"],
      {
        env: MEMORY_PROFILE
          ? { ...process.env, NODE_OPTIONS: "--inspect=127.0.0.1:0" }
          : process.env,
        stdio: MEMORY_PROFILE ? ["ignore", "ignore", "pipe"] : "ignore",
        detached: true,
      },
    );
    // Node prints the inspector URL again after each client disconnects, so
    // endpoints are de-duplicated and each sample iterates over a snapshot.
    const inspectorUrls = new Set<string>();
    server.stderr?.on("data", (chunk) => {
      for (const match of String(chunk).matchAll(
        /ws:\/\/127\.0\.0\.1:\d+\/[0-9a-f-]+/g,
      ))
        inspectorUrls.add(match[0]);
    });
    for (let i = 0; i < 120; i++) {
      try {
        if ((await fetch(`${BASE}/`, { redirect: "manual" })).status) break;
      } catch {
        /* starting */
      }
      await new Promise((resolve) => setTimeout(resolve, 500));
    }
    console.error("# server ready; inspector endpoints:", inspectorUrls.size);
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
    // Heap after forced GC, per inspected process (the npx wrapper and the
    // Next.js server; the server is the one with the large heap).
    const heap: { atSeconds: number; processes: Record<string, number>[] }[] =
      [];
    const sampleHeap = async () => {
      const processes = [];
      for (const url of [...inspectorUrls]) {
        try {
          const client = await cdp(url);
          processes.push(await client.afterGc());
          client.close();
        } catch (error) {
          console.error(
            `# heap sample failed for ${url}: ${(error as Error).message}`,
          );
        }
      }
      heap.push({
        atSeconds: Math.round((Date.now() - started) / 1000),
        processes,
      });
    };
    let heapSampler: NodeJS.Timeout | null = null;
    if (MEMORY_PROFILE) {
      await sampleHeap();
      heapSampler = setInterval(() => void sampleHeap(), 60_000);
    }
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
    console.error("# k6 finished", run.status);
    clearInterval(sampler);
    if (heapSampler) {
      clearInterval(heapSampler);
      await sampleHeap();
    }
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
            // Growth from the first sample after warm-up (180 s) to the end.
            growthPercentAfterWarmup: (() => {
              // Warm-up (route compilation, caches, first requests) ends at 3 min.
              const warm = memory.find((m) => m.atSeconds >= 180) ?? memory[0];
              const last = memory.at(-1)!;
              return (
                Math.round(((last.rssMb - warm.rssMb) / warm.rssMb) * 1000) / 10
              );
            })(),
          }
        : { startMb: memory[0].rssMb, endMb: memory.at(-1)!.rssMb },
      ...(MEMORY_PROFILE ? { heapAfterForcedGcMb: heap } : {}),
    };
    mkdirSync("evaluation/benchmarks/phase7", { recursive: true });
    writeFileSync(
      `evaluation/benchmarks/phase7/${MEMORY_PROFILE ? `memory-profile-${SOAK_MINUTES}min` : SOAK_MINUTES ? `k6-local-soak-${SOAK_MINUTES}min` : "k6-local"}.json`,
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
