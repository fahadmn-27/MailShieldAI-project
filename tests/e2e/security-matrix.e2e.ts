/*
 * Phase 7 security matrix (automated): every API route, called by
 * (a) no session, (b) another signed-in user using the owner's IDs, and
 * (c) a cross-site POST carrying the owner's session cookie, against the
 * production build with a local fake Gmail API and a disposable database.
 *
 *   npm run build
 *   TEST_DATABASE_URL=postgresql://... npm run test:security-matrix
 *
 * Pass criteria (zero tolerance):
 * - the owner's data and settings are unchanged after every attack,
 * - no response contains the owner's data (canary subject, mailbox address),
 * - machine endpoints (Pub/Sub push, maintenance, cleanup) refuse requests
 *   without their signed token or secret,
 * - control: the owner's own request succeeds, so the matrix cannot pass
 *   vacuously.
 */
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { spawn, type ChildProcess } from "node:child_process";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { fakeGmail, PHISHING_HEADERS } from "../db/fake-gmail";

const DB = process.env.TEST_DATABASE_URL;
if (!DB) {
  console.log("TEST_DATABASE_URL is not set; skipping the security matrix.");
  process.exit(0);
}
const PORT = 3219;
const ORIGIN = `http://127.0.0.1:${PORT}`;
const CANARY = `CANARY-SEC-${randomBytes(4).toString("hex")}`;

/** All route files and their exported methods, so a new route cannot be missed. */
function routes() {
  const out: { path: string; methods: string[] }[] = [];
  const walk = (dir: string) => {
    for (const name of readdirSync(dir)) {
      const full = join(dir, name);
      if (statSync(full).isDirectory()) walk(full);
      else if (name === "route.ts") {
        const source = readFileSync(full, "utf8");
        const methods = [
          ...source.matchAll(
            /export (?:async function|const) (GET|POST|PUT|PATCH|DELETE)\b/g,
          ),
        ].map((m) => m[1]);
        out.push({
          path: full.replace(/^app/, "").replace(/\/route\.ts$/, ""),
          methods,
        });
      }
    }
  };
  walk("app/api");
  return out;
}

async function main() {
  const env: Record<string, string> = {
    DATABASE_URL: DB!,
    TOKEN_ENCRYPTION_KEY: randomBytes(32).toString("base64"),
    AUTH_SECRET: randomBytes(32).toString("hex"),
    APP_URL: ORIGIN,
    GOOGLE_CLIENT_ID: "sec-client",
    GOOGLE_CLIENT_SECRET: "sec-secret",
    PLAYBOOK_ENABLED: "true",
    PLAYBOOK_TOOL_MODE: "mock",
    MONITORING_CRON_SECRET: randomBytes(32).toString("hex"),
    CLEANUP_SECRET: randomBytes(32).toString("hex"),
    CRON_SECRET: randomBytes(32).toString("hex"),
    PUBSUB_AUDIENCE: `${ORIGIN}/api/gmail/pubsub`,
    PUBSUB_SERVICE_ACCOUNT: "push@example.iam.gserviceaccount.com",
    ADDON_SERVICE_ACCOUNT: "addon@example.iam.gserviceaccount.com",
    ADDON_CLIENT_ID: "addon-client",
    ADDON_AUDIENCES: `${ORIGIN}/api/addon/gmail/open,${ORIGIN}/api/addon/gmail/start,${ORIGIN}/api/addon/gmail/status`,
  };
  const fake = await fakeGmail({
    canary: CANARY,
    headers: PHISHING_HEADERS.map((header) =>
      header.name === "Subject"
        ? { ...header, value: `${CANARY} subject` }
        : header,
    ),
    messageIds: ["msg-owner"],
  });
  Object.assign(process.env, env, { GMAIL_API_TEST_ROOT_URL: fake.root });
  const root = new URL("../../", import.meta.url);
  const load = (path: string) => import(new URL(path, root).href);
  const { prisma } = await load("lib/db.ts");
  const { encryptSecret } = await load("lib/token-crypto.ts");
  const monitor = await load("lib/gmail/monitor.ts");
  const deepCheck = await load("lib/deep-check/service.ts");
  const orchestrator = await load("lib/playbook/orchestrator.ts");

  const owner = `sec-owner-${randomBytes(4).toString("hex")}`;
  const other = `sec-other-${randomBytes(4).toString("hex")}`;
  const ownerToken = randomBytes(24).toString("hex");
  const otherToken = randomBytes(24).toString("hex");
  let server: ChildProcess | null = null;
  try {
    for (const [id, token] of [
      [owner, ownerToken],
      [other, otherToken],
    ]) {
      await prisma.user.create({
        data: {
          id,
          email: `${id}@example.test`,
          analysisEnabled: id === owner,
        },
      });
      await prisma.session.create({
        data: {
          userId: id,
          sessionToken: token,
          expires: new Date(Date.now() + 3_600_000),
        },
      });
    }
    await prisma.gmailConnection.create({
      data: {
        userId: owner,
        mailboxEmail: `${owner}@example.test`,
        accessTokenEncrypted: encryptSecret("fake-access-token"),
        tokenExpiresAt: new Date(Date.now() + 3_600_000),
        status: "CONNECTED",
        historyId: "100",
        monitoringEnabled: true,
        watchExpiresAt: new Date(Date.now() + 6 * 24 * 3_600_000),
        watchRenewedAt: new Date(),
        grantedScopes:
          "https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/gmail.modify",
        labelsEnabled: true,
      },
    });
    // Phase 6.5: test data is seeded through the dormant website Gmail sync
    // in its re-activated mode (until just before the server starts); the
    // server runs with the dormant default.
    process.env.GMAIL_MONITORING_ENABLED = "true";
    process.env.GMAIL_RESTRICTED_SCOPES_VERIFIED = "true";
    await monitor.processMailbox(owner, "PUSH");
    const email = await prisma.storedEmail.findFirstOrThrow({
      where: { userId: owner },
    });
    const started = await deepCheck.startDeepCheck(owner, email.id, {
      allowUrlSubmission: false,
      allowFileUpload: false,
      behavioral: false,
      playbook: true,
    });
    await orchestrator.drivePlaybookRun(
      started.playbookRunId,
      Date.now() + 900_000,
    );
    const run = await prisma.playbookRun.findUniqueOrThrow({
      where: { id: started.playbookRunId },
      include: { stages: { where: { stageId: "verdict" } } },
    });
    const actionId =
      ((
        run.stages[0]?.output as {
          recommendedActions?: { id?: string }[];
        } | null
      )?.recommendedActions?.[0]?.id as string | undefined) ?? "action-1";

    /** Everything an attacker could try to read or change for the owner. */
    const snapshot = async () => {
      const [
        user,
        connection,
        emails,
        runs,
        events,
        notifications,
        authorizations,
      ] = await Promise.all([
        prisma.user.findUnique({ where: { id: owner } }),
        prisma.gmailConnection.findUnique({ where: { userId: owner } }),
        prisma.storedEmail.findMany({
          where: { userId: owner },
          omit: { plainTextBody: true },
          orderBy: { id: "asc" },
        }),
        prisma.playbookRun.findMany({
          where: { userId: owner },
          orderBy: { id: "asc" },
        }),
        prisma.playbookEvent.count({ where: { run: { userId: owner } } }),
        prisma.notification.findMany({
          where: { userId: owner },
          orderBy: { id: "asc" },
        }),
        prisma.deepCheckAuthorization.count({ where: { userId: owner } }),
      ]);
      return JSON.stringify(
        {
          user,
          connection,
          emails,
          runs,
          events,
          notifications,
          authorizations,
        },
        (key, value) =>
          // Timestamps touched by reads are not state changes.
          ["updatedAt", "lastActiveAt"].includes(key) ? undefined : value,
      );
    };
    const before = await snapshot();

    delete process.env.GMAIL_MONITORING_ENABLED;
    delete process.env.GMAIL_RESTRICTED_SCOPES_VERIFIED;
    server = spawn(
      "npx",
      ["next", "start", "-p", String(PORT), "-H", "127.0.0.1"],
      {
        env: { ...process.env, ...env, NODE_ENV: "production" },
        stdio: "ignore",
        detached: true,
      },
    );
    for (let i = 0; i < 60; i++) {
      try {
        if ((await fetch(`${ORIGIN}/demo`)).ok) break;
      } catch {
        /* starting */
      }
      await new Promise((resolve) => setTimeout(resolve, 500));
    }

    const fill = (path: string) =>
      path
        .replace("[...nextauth]", "session")
        .replace("[emailId]", email.id)
        .replace("[actionId]", actionId)
        .replace(
          /\[id\]/g,
          path.includes("/playbook/")
            ? run.id
            : path.includes("/reports/")
              ? "report-of-owner"
              : email.id,
        );
    const form = () => {
      const body = new FormData();
      for (const [key, value] of Object.entries({
        setting: "labels",
        enabled: "on",
        analysisEnabled: "on",
        mode: "reanalyze",
        confirmation: "DELETE",
        allowUrlSubmission: "on",
        decision: "APPROVED",
        action: "enable",
      }))
        body.append(key, value);
      return body;
    };
    const callers = {
      none: { cookie: undefined as string | undefined, origin: ORIGIN },
      otherUser: {
        cookie: `authjs.session-token=${otherToken}`,
        origin: ORIGIN,
      },
      crossSite: {
        cookie: `authjs.session-token=${ownerToken}`,
        origin: "https://evil.example",
      },
    };
    const findings: string[] = [];
    let requests = 0;
    const SKIP = new Set(["/api/auth/[...nextauth]"]); // the sign-in framework itself
    const all = routes().filter((route) => !SKIP.has(route.path));
    // Account deletion last: it ends the calling user's own session.
    all.sort(
      (a, b) =>
        Number(a.path.includes("account/delete")) -
        Number(b.path.includes("account/delete")),
    );
    for (const route of all)
      for (const method of route.methods)
        for (const [name, caller] of Object.entries(callers)) {
          if (method === "GET" && name === "crossSite") continue; // GETs must be side-effect free; covered by "none"/"otherUser"
          const response = await fetch(`${ORIGIN}${fill(route.path)}`, {
            method,
            redirect: "manual",
            headers: {
              ...(caller.cookie ? { cookie: caller.cookie } : {}),
              origin: caller.origin,
              referer: `${caller.origin}/`,
            },
            ...(method === "GET" ? {} : { body: form() }),
          });
          requests++;
          const text = await response.text();
          if (text.includes(CANARY) || text.includes(`${owner}@example.test`))
            findings.push(
              `${name} ${method} ${route.path}: response contains owner data (${response.status})`,
            );
        }

    // Machine endpoints without their token or secret.
    for (const path of [
      "/api/gmail/pubsub",
      "/api/gmail/maintenance",
      "/api/cleanup",
      "/api/addon/gmail/open",
      "/api/addon/gmail/start",
      "/api/addon/gmail/status",
    ]) {
      const response = await fetch(`${ORIGIN}${path}`, {
        method: "POST",
        body: "{}",
      });
      if (response.status < 400)
        findings.push(
          `${path} accepted an unauthenticated request (${response.status})`,
        );
    }

    // The add-on endpoints with a forged Google token and a claimed user.
    const forged = (claims: Record<string, unknown>) =>
      [
        Buffer.from(JSON.stringify({ alg: "RS256", kid: "x" })).toString(
          "base64url",
        ),
        Buffer.from(JSON.stringify(claims)).toString("base64url"),
        "c2lnbmF0dXJl",
      ].join(".");
    for (const action of ["open", "start", "status"]) {
      const response = await fetch(`${ORIGIN}/api/addon/gmail/${action}`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${forged({ aud: `${ORIGIN}/api/addon/gmail/${action}`, email: "addon@example.iam.gserviceaccount.com", email_verified: true, iss: "https://accounts.google.com", exp: Math.floor(Date.now() / 1000) + 600 })}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          authorizationEventObject: {
            userIdToken: forged({ sub: "x" }),
            userOAuthToken: "t",
          },
          gmail: { messageId: "msg-owner", accessToken: "t" },
        }),
      });
      requests++;
      const text = await response.text();
      if (response.status !== 401 || text.includes(CANARY))
        findings.push(
          `/api/addon/gmail/${action} accepted a forged Google token (${response.status})`,
        );
    }

    const after = await snapshot();
    if (after !== before) findings.push("the owner's data or settings changed");

    // Control: the owner can read their own risk assessment.
    const control = await fetch(`${ORIGIN}/api/risk/${email.id}`, {
      headers: { cookie: `authjs.session-token=${ownerToken}` },
    });
    assert.equal(
      control.status,
      200,
      "control: the owner's own request succeeds",
    );
    const otherRead = await fetch(`${ORIGIN}/api/risk/${email.id}`, {
      headers: { cookie: `authjs.session-token=${otherToken}` },
    });
    assert(
      otherRead.status === 404 ||
        otherRead.status === 403 ||
        otherRead.status === 401,
      `other user reading the owner's risk: ${otherRead.status}`,
    );

    // Control: a legitimate change by the owner IS detected by the snapshot.
    const change = new FormData();
    change.append("setting", "lookups");
    change.append("enabled", "on");
    await fetch(`${ORIGIN}/api/settings/privacy`, {
      method: "POST",
      redirect: "manual",
      headers: {
        cookie: `authjs.session-token=${ownerToken}`,
        origin: ORIGIN,
        referer: `${ORIGIN}/`,
      },
      body: change,
    });
    assert.notEqual(
      await snapshot(),
      before,
      "control: the snapshot detects a real change",
    );

    console.log(
      JSON.stringify({ routes: all.length, requests, findings }, null, 2),
    );
    assert.deepEqual(findings, [], "zero security findings");
    console.log(JSON.stringify({ result: "PASS" }));
  } finally {
    if (server?.pid)
      try {
        process.kill(-server.pid, "SIGTERM");
      } catch {
        /* stopped */
      }
    fake.server.close();
    await prisma.user
      .deleteMany({ where: { id: { in: [owner, other] } } })
      .catch(() => {});
    await prisma.$disconnect();
  }
}

main().then(
  () => process.exit(0),
  (error) => {
    console.error(error);
    process.exit(1);
  },
);
