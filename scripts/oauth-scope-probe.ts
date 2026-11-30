/*
 * Gmail OAuth permission probe (Phase 6.1 permission-design verification).
 *
 * Run by a team member on their own computer, against a DEDICATED Google test
 * account and a separate Google Cloud test project. See
 * docs/oauth-permission-test.md for the full procedure.
 *
 * What it records: for each Gmail API call, only the HTTP status, Google's
 * error reason and message, the token's granted scopes, and whether certain
 * fields were present (true/false). It never prints or saves email content,
 * headers, snippets, addresses, tokens, or message IDs.
 *
 * Usage:
 *   PROBE_CLIENT_ID=... PROBE_CLIENT_SECRET=... \
 *     npx tsx scripts/oauth-scope-probe.ts <case> [--write] [--keep-grants]
 *
 * Cases: metadata | metadata+modify | modify | readonly | metadata+readonly |
 *        incremental-separate | incremental-merged
 */
import { createHash, randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { mkdirSync, writeFileSync } from "node:fs";
import { google, type gmail_v1 } from "googleapis";

const S = {
  metadata: "https://www.googleapis.com/auth/gmail.metadata",
  readonly: "https://www.googleapis.com/auth/gmail.readonly",
  modify: "https://www.googleapis.com/auth/gmail.modify",
};
const CASES: Record<string, { steps: { scopes: string[]; merge: boolean }[] }> =
  {
    metadata: { steps: [{ scopes: [S.metadata], merge: false }] },
    "metadata+modify": {
      steps: [{ scopes: [S.metadata, S.modify], merge: false }],
    },
    modify: { steps: [{ scopes: [S.modify], merge: false }] },
    readonly: { steps: [{ scopes: [S.readonly], merge: false }] },
    "metadata+readonly": {
      steps: [{ scopes: [S.metadata, S.readonly], merge: false }],
    },
    // First the monitoring grant, then a separate Deep Check grant.
    "incremental-separate": {
      steps: [
        { scopes: [S.metadata, S.modify], merge: false },
        { scopes: [S.readonly], merge: false },
      ],
    },
    "incremental-merged": {
      steps: [
        { scopes: [S.metadata, S.modify], merge: true },
        { scopes: [S.readonly], merge: true },
      ],
    },
  };

type Probe = {
  token: string;
  probe: string;
  status: number | null;
  ok: boolean;
  reason?: string;
  message?: string;
  present?: Record<string, boolean>;
};

const results: Probe[] = [];
const write = process.argv.includes("--write");
const keepGrants = process.argv.includes("--keep-grants");
const caseName = process.argv[2] ?? "";
const plan = CASES[caseName];

function errorInfo(error: unknown) {
  const value = error as {
    code?: number;
    response?: { status?: number; data?: { error?: unknown } };
    errors?: { reason?: string; message?: string }[];
  };
  const status = value.response?.status ?? value.code ?? null;
  const first = value.errors?.[0];
  // Google's error text describes the permission problem; it contains no
  // mailbox data. It is cut short anyway.
  return {
    status: typeof status === "number" ? status : null,
    reason: first?.reason?.slice(0, 80),
    message: first?.message?.slice(0, 160),
  };
}

async function probe(
  token: string,
  name: string,
  call: () => Promise<{ status: number; present?: Record<string, boolean> }>,
) {
  try {
    const { status, present } = await call();
    results.push({ token, probe: name, status, ok: true, present });
  } catch (error) {
    results.push({ token, probe: name, ok: false, ...errorInfo(error) });
  }
}

function consent(scopes: string[], merge: boolean) {
  const clientId = process.env.PROBE_CLIENT_ID;
  const clientSecret = process.env.PROBE_CLIENT_SECRET;
  if (!clientId || !clientSecret)
    throw new Error("Set PROBE_CLIENT_ID and PROBE_CLIENT_SECRET.");
  return new Promise<InstanceType<typeof google.auth.OAuth2>>(
    (resolve, reject) => {
      const verifier = randomBytes(48).toString("base64url");
      const challenge = createHash("sha256")
        .update(verifier)
        .digest("base64url");
      const state = randomBytes(16).toString("hex");
      const server = createServer(async (req, res) => {
        const url = new URL(req.url ?? "/", "http://127.0.0.1");
        if (url.pathname !== "/callback") return res.end();
        res.end("Probe received the authorization. You can close this tab.");
        server.close();
        try {
          if (url.searchParams.get("state") !== state)
            throw new Error("State mismatch.");
          const code = url.searchParams.get("code");
          if (!code)
            throw new Error(
              `Consent not completed: ${url.searchParams.get("error")}`,
            );
          const { tokens } = await client.getToken({
            code,
            codeVerifier: verifier,
          });
          client.setCredentials(tokens);
          resolve(client);
        } catch (error) {
          reject(error);
        }
      });
      let client: InstanceType<typeof google.auth.OAuth2>;
      server.listen(0, "127.0.0.1", () => {
        const port = (server.address() as { port: number }).port;
        client = new google.auth.OAuth2(
          clientId,
          clientSecret,
          `http://127.0.0.1:${port}/callback`,
        );
        const authUrl = client.generateAuthUrl({
          access_type: "offline",
          prompt: "consent",
          scope: scopes,
          include_granted_scopes: merge,
          state,
          code_challenge: challenge,
          code_challenge_method: "S256" as never,
        });
        console.log(
          `\nOpen this URL in a browser signed in to the TEST account only:\n${authUrl}\n`,
        );
      });
    },
  );
}

async function grantedScopes(client: InstanceType<typeof google.auth.OAuth2>) {
  const { token } = await client.getAccessToken();
  const info = await client.getTokenInfo(token!);
  return info.scopes.filter((scope) => scope.includes("gmail")).sort();
}

async function probeToken(
  label: string,
  client: InstanceType<typeof google.auth.OAuth2>,
) {
  const gmail = google.gmail({ version: "v1", auth: client });
  results.push({
    token: label,
    probe: `granted scopes: ${(await grantedScopes(client)).map((s) => s.split("/").pop()).join(", ")}`,
    status: null,
    ok: true,
  });
  let id: string | null = null;
  await probe(label, "messages.list (no query)", async () => {
    const r = await gmail.users.messages.list({ userId: "me", maxResults: 1 });
    id = r.data.messages?.[0]?.id ?? null;
    return { status: r.status, present: { anyMessage: Boolean(id) } };
  });
  await probe(label, "messages.list with q search", async () => {
    const r = await gmail.users.messages.list({
      userId: "me",
      maxResults: 1,
      q: "in:inbox",
    });
    return { status: r.status };
  });
  const shape = (m: gmail_v1.Schema$Message) => ({
    snippet: Boolean(m.snippet),
    headers: Boolean(m.payload?.headers?.length),
    parts: Boolean(m.payload?.parts?.length),
    bodyData: Boolean(
      m.payload?.body?.data || m.payload?.parts?.some((p) => p.body?.data),
    ),
    raw: Boolean(m.raw),
  });
  for (const format of ["minimal", "metadata", "full", "raw"] as const)
    await probe(label, `messages.get format=${format}`, async () => {
      if (!id) throw new Error("No message to test.");
      const r = await gmail.users.messages.get({
        userId: "me",
        id,
        format,
        metadataHeaders: format === "metadata" ? ["From", "Subject"] : [],
      });
      return { status: r.status, present: shape(r.data) };
    });
  await probe(
    label,
    "messages.get metadata with field mask (no snippet)",
    async () => {
      if (!id) throw new Error("No message to test.");
      const r = await gmail.users.messages.get({
        userId: "me",
        id,
        format: "metadata",
        metadataHeaders: ["From"],
        fields: "id,threadId,labelIds,historyId,internalDate,payload/headers",
      });
      return { status: r.status, present: shape(r.data) };
    },
  );
  await probe(label, "history.list", async () => {
    const profile = await gmail.users.getProfile({ userId: "me" });
    const r = await gmail.users.history.list({
      userId: "me",
      startHistoryId: profile.data.historyId!,
      maxResults: 1,
    });
    return { status: r.status };
  });
  await probe(label, "labels.list", async () => {
    const r = await gmail.users.labels.list({ userId: "me" });
    return { status: r.status };
  });
  if (!write) return;
  // Write checks touch only a temporary probe label on the test account.
  let labelId: string | null = null;
  await probe(label, "labels.create (temporary probe label)", async () => {
    const r = await gmail.users.labels.create({
      userId: "me",
      requestBody: {
        name: `MailShield-Probe-${randomBytes(3).toString("hex")}`,
      },
    });
    labelId = r.data.id ?? null;
    return { status: r.status };
  });
  await probe(label, "messages.modify add+remove probe label", async () => {
    if (!id || !labelId) throw new Error("No message or label to test.");
    await gmail.users.messages.modify({
      userId: "me",
      id,
      requestBody: { addLabelIds: [labelId] },
    });
    const r = await gmail.users.messages.modify({
      userId: "me",
      id,
      requestBody: { removeLabelIds: [labelId] },
    });
    return { status: r.status };
  });
  if (labelId)
    await probe(label, "labels.delete (cleanup)", async () => {
      const r = await gmail.users.labels.delete({ userId: "me", id: labelId! });
      return { status: r.status };
    });
}

async function main() {
  if (!plan) {
    console.error(
      `Unknown case. Choose one of: ${Object.keys(CASES).join(", ")}`,
    );
    process.exit(2);
  }
  const clients: InstanceType<typeof google.auth.OAuth2>[] = [];
  for (const [index, step] of plan.steps.entries()) {
    console.log(
      `Step ${index + 1}: consent for ${step.scopes.map((s) => s.split("/").pop()).join(" + ")} (include_granted_scopes=${step.merge})`,
    );
    clients.push(await consent(step.scopes, step.merge));
    // Re-test every token after each consent: a later grant may change
    // what an earlier token can do.
    for (const [n, client] of clients.entries())
      await probeToken(`token${n + 1} after step ${index + 1}`, client);
  }
  if (clients.length > 1 && !keepGrants) {
    // Revoke the second grant and re-test the first (isolation check).
    await clients[1].revokeCredentials().catch(() => undefined);
    await probeToken("token1 after revoking token2", clients[0]);
  }
  if (!keepGrants)
    for (const client of clients)
      await client.revokeCredentials().catch(() => undefined);

  const report = {
    case: caseName,
    write,
    ranAt: new Date().toISOString(),
    note: "Status codes and booleans only; no mailbox content, IDs, or tokens.",
    results,
  };
  mkdirSync("probe-results", { recursive: true });
  const file = `probe-results/${caseName}-${Date.now()}.json`;
  writeFileSync(file, JSON.stringify(report, null, 2));
  console.table(
    results.map((r) => ({
      token: r.token,
      probe: r.probe,
      status: r.status,
      ok: r.ok,
      reason: r.reason ?? "",
      present: r.present
        ? Object.entries(r.present)
            .filter(([, v]) => v)
            .map(([k]) => k)
            .join(",")
        : "",
    })),
  );
  console.log(`Saved ${file}`);
}

main().catch((error) => {
  console.error(
    "Probe failed:",
    error instanceof Error ? error.message : error,
  );
  process.exit(1);
});
