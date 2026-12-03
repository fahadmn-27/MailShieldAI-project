import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, createSign } from "node:crypto";
import { readFileSync } from "node:fs";
import { loadServerModules, skipReason, uniqueId } from "./helpers";

/*
 * Phase 6.5 (MVP): the Gmail Add-on backend, end to end on a disposable
 * database with Gmail and every AI/intel host stubbed (no network).
 * - only Google-signed requests for our endpoint and service account pass;
 * - linking needs the same Google account, a fresh nonce, and a click;
 * - opening the add-on reads nothing; one fetch happens only on consent;
 * - tokens are never stored; content is stored encrypted;
 * - add-on content reaches no AI provider unless that provider is approved.
 */
delete process.env.GMAIL_MONITORING_ENABLED;
delete process.env.GMAIL_RESTRICTED_SCOPES_VERIFIED;
delete process.env.ADDON_AI_PROVIDERS_APPROVED;
process.env.PLAYBOOK_ENABLED = "true";
process.env.APP_URL ||= "http://localhost:3000";
// An AI provider is configured, so only the Gmail gate can stop AI calls.
process.env.AI_PROVIDER = "deepseek";
process.env.DEEPSEEK_API_KEY = "test-key-not-real";
process.env.DEEPSEEK_MODEL = "deepseek-test";
process.env.PLAYBOOK_AGENT_PROVIDER = "deepseek";

const SERVICE_ACCOUNT = "addon-sa@example-project.iam.gserviceaccount.com";
const CLIENT_ID = "1234567890-addon.apps.googleusercontent.com";
const ENDPOINT = "https://mailshield.example/api/addon/gmail/start";
const { privateKey, publicKey } = generateKeyPairSync("rsa", {
  modulusLength: 2048,
});
const other = generateKeyPairSync("rsa", { modulusLength: 2048 });
const certs = {
  k1: publicKey.export({ type: "spki", format: "pem" }) as string,
};

function jwt(
  claims: Record<string, unknown>,
  key = privateKey,
  kid = "k1",
): string {
  const now = Math.floor(Date.now() / 1000);
  const enc = (value: unknown) =>
    Buffer.from(JSON.stringify(value)).toString("base64url");
  const body = `${enc({ alg: "RS256", typ: "JWT", kid })}.${enc({
    iss: "https://accounts.google.com",
    iat: now - 10,
    exp: now + 600,
    ...claims,
  })}`;
  const signature = createSign("RSA-SHA256").update(body).sign(key);
  return `${body}.${signature.toString("base64url")}`;
}

const config = {
  configured: true,
  serviceAccount: SERVICE_ACCOUNT,
  clientId: CLIENT_ID,
  audiences: [ENDPOINT],
  certs,
};
const systemToken = (claims: Record<string, unknown> = {}, key = privateKey) =>
  jwt(
    {
      aud: ENDPOINT,
      email: SERVICE_ACCOUNT,
      email_verified: true,
      sub: "sa",
      ...claims,
    },
    key,
  );

test(
  "only Google-signed requests for this endpoint and service account are accepted",
  { skip: skipReason },
  async () => {
    const { load } = await loadServerModules();
    const verify = await load("lib/addon/verify.ts");
    await assert.rejects(
      () =>
        verify.verifyGoogleRequest("Bearer x", {
          ...config,
          configured: false,
        }),
      /ADDON_NOT_CONFIGURED/,
    );
    await verify.verifyGoogleRequest(`Bearer ${systemToken()}`, config);
    for (const [name, header] of [
      ["no header", null],
      ["not bearer", `Basic ${systemToken()}`],
      ["forged signature", `Bearer ${systemToken({}, other.privateKey)}`],
      [
        "wrong audience",
        `Bearer ${systemToken({ aud: "https://evil.example/x" })}`,
      ],
      [
        "wrong service account",
        `Bearer ${systemToken({ email: "attacker@example.com" })}`,
      ],
      ["unverified email", `Bearer ${systemToken({ email_verified: false })}`],
      ["expired", `Bearer ${systemToken({ iat: 1, exp: 2 })}`],
      [
        "wrong issuer",
        `Bearer ${systemToken({ iss: "https://evil.example" })}`,
      ],
      ["unsigned", `Bearer ${systemToken().split(".").slice(0, 2).join(".")}.`],
    ] as const)
      await assert.rejects(
        () => verify.verifyGoogleRequest(header, config),
        /ADDON_UNAUTHORIZED/,
        name,
      );
    const user = await verify.verifyAddonUser(
      {
        authorizationEventObject: {
          userIdToken: jwt({
            aud: CLIENT_ID,
            sub: "google-sub-1",
            email: "tester@example.test",
            email_verified: true,
          }),
        },
      },
      config,
    );
    assert.deepEqual(user, {
      sub: "google-sub-1",
      email: "tester@example.test",
    });
    for (const token of [
      undefined,
      jwt({ aud: "other-client", sub: "google-sub-1" }),
      jwt({ aud: CLIENT_ID, sub: "google-sub-1" }, other.privateKey),
    ])
      await assert.rejects(
        () =>
          verify.verifyAddonUser(
            { authorizationEventObject: { userIdToken: token } },
            config,
          ),
        /ADDON_USER_UNKNOWN/,
      );
  },
);

// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function makeUser(prisma: any, sub: string) {
  const userId = uniqueId("addon");
  await prisma.user.create({
    data: {
      id: userId,
      email: `${userId}@example.test`,
      analysisEnabled: true,
      accounts: {
        create: {
          type: "oidc",
          provider: "google",
          providerAccountId: sub,
        },
      },
    },
  });
  return userId;
}

test(
  "linking needs the same Google account and a fresh, untampered nonce",
  { skip: skipReason },
  async () => {
    const { load } = await loadServerModules();
    const { prisma } = await load("lib/db.ts");
    const link = await load("lib/addon/link.ts");
    const { encryptSecret } = await load("lib/token-crypto.ts");
    const sub = uniqueId("sub");
    const owner = await makeUser(prisma, sub);
    const attacker = await makeUser(prisma, uniqueId("sub"));
    try {
      const nonce = link.createLinkNonce(sub, "tester@example.test");
      await assert.rejects(() => {
        // Flip one character inside the sealed payload.
        const i = Math.floor(nonce.length / 2);
        const flipped = nonce[i] === "A" ? "B" : "A";
        return link.linkAddon(
          owner,
          nonce.slice(0, i) + flipped + nonce.slice(i + 1),
        );
      }, /ADDON_LINK_INVALID/);
      await assert.rejects(
        () =>
          link.linkAddon(
            owner,
            encryptSecret(
              JSON.stringify({
                purpose: "gmail-addon-link",
                sub,
                exp: Date.now() - 1,
              }),
            ),
          ),
        /ADDON_LINK_EXPIRED/,
      );
      await assert.rejects(
        () =>
          link.linkAddon(
            owner,
            encryptSecret(
              JSON.stringify({
                purpose: "other",
                sub,
                exp: Date.now() + 60_000,
              }),
            ),
          ),
        /ADDON_LINK_INVALID/,
      );
      // Someone else's MailShield account cannot claim this Google account.
      await assert.rejects(
        () => link.linkAddon(attacker, nonce),
        /ADDON_LINK_ACCOUNT_MISMATCH/,
      );
      assert.equal(await link.linkedUserFor(sub), null);
      await link.linkAddon(owner, nonce);
      assert.equal(await link.linkedUserFor(sub), owner);
      // The link lapses if the account no longer signs in with that Google account.
      await prisma.account.updateMany({
        where: { userId: owner },
        data: { providerAccountId: "changed" },
      });
      assert.equal(await link.linkedUserFor(sub), null);
      await prisma.account.updateMany({
        where: { userId: owner },
        data: { providerAccountId: sub },
      });
      await link.unlinkAddon(owner);
      assert.equal(await link.linkedUserFor(sub), null);
    } finally {
      await prisma.user.deleteMany({
        where: { id: { in: [owner, attacker] } },
      });
    }
  },
);

const EML = readFileSync(
  new URL("../fixtures/phase3-upload.eml", import.meta.url),
);
const USER_TOKEN = "ya29.USER-TOKEN-must-never-be-stored";
const MESSAGE_TOKEN = "MESSAGE-TOKEN-must-never-be-stored";

function event(messageId: string | undefined, scopes?: string[]) {
  return {
    commonEventObject: { hostApp: "GMAIL" },
    authorizationEventObject: {
      userOAuthToken: USER_TOKEN,
      ...(scopes ? { authorizedScopes: scopes } : {}),
    },
    gmail: messageId ? { messageId, accessToken: MESSAGE_TOKEN } : {},
  };
}

type Call = { url: string; headers: Record<string, string> };
function stubFetch(gmail: (url: string) => Response) {
  const calls: Call[] = [];
  const original = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input instanceof Request ? input.url : input);
    calls.push({
      url,
      headers: Object.fromEntries(new Headers(init?.headers).entries()),
    });
    if (url.startsWith("https://gmail.googleapis.com/")) return gmail(url);
    // Every other host (AI providers, intel services) is unreachable here.
    throw new Error(`blocked in test: ${new URL(url).host}`);
  }) as typeof fetch;
  return { calls, restore: () => (globalThis.fetch = original) };
}

test(
  "open reads nothing; consent fetches once; no token stored; no AI without approval",
  { skip: skipReason },
  async () => {
    const { load } = await loadServerModules();
    const { prisma } = await load("lib/db.ts");
    const link = await load("lib/addon/link.ts");
    const service = await load("lib/addon/service.ts");
    const verify = await load("lib/addon/verify.ts");
    const sub = uniqueId("sub");
    const userId = await makeUser(prisma, sub);
    const user = { sub, email: "tester@example.test" };
    const messageId = uniqueId("msg").replace("-", "");
    const fetchStub = stubFetch(
      () =>
        new Response(
          JSON.stringify({ id: messageId, raw: EML.toString("base64url") }),
          {
            status: 200,
            headers: { "content-type": "application/json" },
          },
        ),
    );
    try {
      // Not linked yet: a Connect card, and nothing is read.
      const unlinked = await service.handleOpen(event(messageId), user);
      assert.match(JSON.stringify(unlinked), /link\/gmail-addon\?nonce=/);
      const work: Array<() => Promise<unknown>> = [];
      const notLinkedStart = await service.handleStart(
        event(messageId),
        user,
        (w: () => Promise<unknown>) => work.push(w),
      );
      assert.match(JSON.stringify(notLinkedStart), /Connect to MailShield/);
      assert.equal(fetchStub.calls.length, 0);

      await link.linkAddon(userId, link.createLinkNonce(sub, user.email));
      const consent = JSON.stringify(
        await service.handleOpen(event(messageId), user),
      );
      assert.match(consent, /Nothing from this email has been read/);
      assert.match(consent, /AI is not used for Gmail messages yet/);
      assert.equal(
        fetchStub.calls.length,
        0,
        "opening the add-on reads nothing",
      );

      // A missing granular scope asks for it instead of fetching.
      const ask = await service.handleStart(
        event(messageId, [verify.ADDON_REQUIRED_SCOPES[0]]),
        user,
        (w: () => Promise<unknown>) => work.push(w),
      );
      assert.match(
        JSON.stringify(ask),
        /requesting_google_scopes|requestScopes|scopes/i,
      );
      assert.equal(fetchStub.calls.length, 0);

      const started = JSON.stringify(
        await service.handleStart(
          event(messageId, verify.ADDON_REQUIRED_SCOPES),
          user,
          (w: () => Promise<unknown>) => work.push(w),
        ),
      );
      assert.match(started, /Deep Check started/);
      // One small size check, then the original message, once.
      assert.deepEqual(
        fetchStub.calls.map((call) => new URL(call.url).search),
        ["?format=metadata", "?format=raw"],
      );
      for (const call of fetchStub.calls) {
        assert.equal(call.headers.authorization, `Bearer ${USER_TOKEN}`);
        assert.equal(call.headers["x-goog-gmail-access-token"], MESSAGE_TOKEN);
      }
      assert.equal(work.length, 1, "the Deep Check runs in the background");
      await work[0]();

      const email = await prisma.storedEmail.findFirstOrThrow({
        where: { userId, source: "GMAIL_ADDON", gmailMessageId: messageId },
        include: {
          rawMessage: true,
          content: true,
          deepCheckAuthorizations: true,
          playbookRuns: true,
        },
      });
      assert.equal(email.plainTextBody, null);
      assert.ok(email.rawMessage, "the original message is kept, encrypted");
      assert.ok(
        !Buffer.from(email.rawMessage!.ciphertext)
          .toString("latin1")
          .includes("suspended"),
      );
      assert.equal(email.deepCheckAuthorizations[0].origin, "GMAIL_ADDON");
      assert.equal(
        email.deepCheckAuthorizations[0].consentVersion,
        service.ADDON_CONSENT_VERSION,
      );
      assert.equal(
        email.playbookRuns[0].engine,
        "LOCAL_COLLECTORS",
        "no AI agent without approval",
      );
      assert.equal(
        await prisma.analysisReport.count({
          where: { storedEmailId: email.id },
        }),
        0,
      );
      const hosts = fetchStub.calls.map((call) => new URL(call.url).host);
      assert.ok(
        !hosts.some((host) => /deepseek|openai|anthropic/.test(host)),
        `no AI provider was contacted: ${hosts.join(",")}`,
      );
      // No token anywhere in the user's stored rows.
      const dump = JSON.stringify(
        await prisma.user.findUnique({
          where: { id: userId },
          include: {
            emails: {
              include: {
                deepCheckAuthorizations: true,
                playbookRuns: { include: { events: true } },
              },
            },
            addonLinks: true,
          },
        }),
      );
      assert.ok(
        !dump.includes("USER-TOKEN") && !dump.includes("MESSAGE-TOKEN"),
      );

      // Status shows the result; a second click reuses the stored copy.
      const status = JSON.stringify(
        await service.handleStatus(event(messageId), user),
      );
      assert.match(status, /Status:/);
      assert.match(status, /without AI/);
      // A second click: no Gmail call, no second Deep Check, the result card.
      const gmailCalls = fetchStub.calls.length;
      const again = JSON.stringify(
        await service.handleStart(event(messageId), user, () => {
          throw new Error("no second Deep Check");
        }),
      );
      assert.match(again, /Status:/);
      assert.equal(fetchStub.calls.length, gmailCalls);
      assert.equal(
        await prisma.storedEmail.count({
          where: { userId, gmailMessageId: messageId },
        }),
        1,
      );
    } finally {
      fetchStub.restore();
      await prisma.user.deleteMany({ where: { id: userId } });
    }
  },
);

test(
  "raw message unavailable: reduced Deep Check, disclosed; rejected token: nothing stored",
  { skip: skipReason },
  async () => {
    const { load } = await loadServerModules();
    const { prisma } = await load("lib/db.ts");
    const link = await load("lib/addon/link.ts");
    const service = await load("lib/addon/service.ts");
    const sub = uniqueId("sub");
    const userId = await makeUser(prisma, sub);
    const user = { sub, email: null };
    await link.linkAddon(userId, link.createLinkNonce(sub, null));
    const full = {
      id: "m1",
      payload: {
        mimeType: "text/plain",
        headers: [
          { name: "From", value: "Billing <billing@example.test>" },
          { name: "Subject", value: "Invoice" },
          { name: "Date", value: "Mon, 28 Sep 2026 10:00:00 +0000" },
        ],
        body: {
          data: Buffer.from("Please see the invoice.").toString("base64url"),
        },
      },
    };
    let stub = stubFetch((url) =>
      url.includes("format=raw")
        ? new Response(
            JSON.stringify({ error: { status: "PERMISSION_DENIED" } }),
            { status: 403 },
          )
        : new Response(JSON.stringify(full), { status: 200 }),
    );
    try {
      const card = JSON.stringify(
        await service.handleStart(event("reducedMsg1"), user, () => undefined),
      );
      assert.match(card, /reduced form/);
      const email = await prisma.storedEmail.findFirstOrThrow({
        where: { userId, gmailMessageId: "reducedMsg1" },
        include: { rawMessage: true },
      });
      assert.equal(email.rawMessage, null);
      assert.match(
        email.parseNote ?? "",
        /Reduced Deep Check: Gmail did not provide the original message\. Not examined: independent SPF, DKIM and DMARC verification/,
      );
      stub.restore();
      stub = stubFetch(() => new Response("{}", { status: 401 }));
      await assert.rejects(
        () => service.handleStart(event("rejectedMsg1"), user, () => undefined),
        /ADDON_TOKEN_REJECTED/,
      );
      assert.equal(
        await prisma.storedEmail.count({
          where: { userId, gmailMessageId: "rejectedMsg1" },
        }),
        0,
      );
      await assert.rejects(
        () => service.handleStart(event("../../etc"), user, () => undefined),
        /ADDON_NO_MESSAGE/,
      );
    } finally {
      stub.restore();
      await prisma.user.deleteMany({ where: { id: userId } });
    }
  },
);

test(
  "the AI gate: Gmail Add-on content only to approved providers; other sources unchanged",
  { skip: skipReason },
  async () => {
    const { load } = await loadServerModules();
    const gate = await load("lib/ai-gate.ts");
    const service = await load("lib/addon/service.ts");
    assert.equal(
      gate.aiApprovedForSource("GMAIL_ADDON", "deepseek", {}),
      false,
    );
    assert.equal(
      gate.aiApprovedForSource("GMAIL_ADDON", null, {
        ADDON_AI_PROVIDERS_APPROVED: "anthropic",
      }),
      false,
    );
    assert.equal(
      gate.aiApprovedForSource("GMAIL_ADDON", "deepseek", {
        ADDON_AI_PROVIDERS_APPROVED: "anthropic",
      }),
      false,
    );
    assert.equal(
      gate.aiApprovedForSource("GMAIL_ADDON", "Anthropic", {
        ADDON_AI_PROVIDERS_APPROVED: " anthropic ,openai",
      }),
      true,
    );
    assert.equal(gate.aiApprovedForSource("EML_UPLOAD", "deepseek", {}), true);
    assert.equal(gate.aiApprovedForSource("GMAIL", "deepseek", {}), true);
    const env = {
      PLAYBOOK_AGENT_PROVIDER: "anthropic",
      ANTHROPIC_API_KEY: "x",
      PLAYBOOK_AGENT_MODEL: "model",
      AI_PROVIDER: "deepseek",
      DEEPSEEK_API_KEY: "x",
      DEEPSEEK_MODEL: "m",
    };
    assert.match(service.aiStatement(env), /AI is not used/);
    assert.match(
      service.aiStatement({ ...env, ADDON_AI_PROVIDERS_APPROVED: "anthropic" }),
      /AI Playbook Agent \(anthropic\) analyzes it.*other AI engine is not used/,
    );
  },
);
