/*
 * MailShield Phase 6.5 proof of concept, part 2: HTTP-runtime Gmail add-on.
 * TEST ACCOUNT AND SYNTHETIC EMAILS ONLY. Runs on the owner's computer and is
 * reached by Google through a temporary HTTPS tunnel. Not part of MailShield.
 *
 *   ADDON_PUBLIC_URL=https://<tunnel host> \
 *   ADDON_SERVICE_ACCOUNT=<serviceAccountEmail from gcloud> \
 *   ADDON_CLIENT_ID=<OAuth client ID from Marketplace SDK > HTTP Deployments> \
 *   npm run poc:addon-http
 *
 * Every request must carry Google's signed system ID token (P15). The user
 * ID token identifies the user (P13). The message is fetched once, inside
 * the consent click, with the user token plus the per-message token
 * (X-Goog-Gmail-Access-Token); both live only in memory for that request.
 * The investigation is simulated (90 s, no AI, no external service) to test
 * the asynchronous pattern (P12). Results hold no content: statuses,
 * presence flags, sizes, SHA-256 hashes, and timings only.
 */
/* eslint-disable @typescript-eslint/no-explicit-any -- Gmail API JSON in a throwaway test server */
import { createServer, type IncomingMessage } from "node:http";
import { createHash, randomUUID } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { OAuth2Client } from "google-auth-library";
import PostalMime from "postal-mime";
import {
  systemResolver,
  verifyEmailAuthentication,
} from "../../../lib/playbook/integrations/email-auth";

const PORT = Number(process.env.PORT ?? 8787);
const PUBLIC_URL = (process.env.ADDON_PUBLIC_URL ?? "").replace(/\/$/, "");
const SERVICE_ACCOUNT = process.env.ADDON_SERVICE_ACCOUNT ?? "";
/** The add-on's OAuth client ID (the audience of user ID tokens). */
const CLIENT_ID = process.env.ADDON_CLIENT_ID ?? "";
if (!PUBLIC_URL || !SERVICE_ACCOUNT)
  throw new Error("Set ADDON_PUBLIC_URL and ADDON_SERVICE_ACCOUNT.");
const GMAIL = "https://gmail.googleapis.com/gmail/v1/users/me/messages/";
const verifier = new OAuth2Client();
const sha256 = (data: Buffer | string) =>
  createHash("sha256").update(data).digest("hex");
const OUT = "poc-results";
mkdirSync(OUT, { recursive: true });
const record = (name: string, data: unknown) => {
  const file = `${OUT}/http-${name}-${Date.now()}.json`;
  writeFileSync(file, `${JSON.stringify(data, null, 2)}\n`);
  console.log(`saved ${file}`);
};

type AddonEvent = {
  commonEventObject?: { hostApp?: string; platform?: string };
  authorizationEventObject?: {
    userOAuthToken?: string;
    userIdToken?: string;
    systemIdToken?: string;
    authorizedScopes?: string[];
  };
  gmail?: { messageId?: string; threadId?: string; accessToken?: string };
};

/** P15: only Google may call the add-on. Returns the matched audience. */
async function verifyGoogle(req: IncomingMessage, path: string) {
  const header = req.headers.authorization ?? "";
  if (!header.startsWith("Bearer ")) throw new Error("NO_SYSTEM_TOKEN");
  const token = header.slice(7);
  // The audience is recorded so the implementation can pin the exact value.
  for (const audience of [
    `${PUBLIC_URL}${path}`,
    PUBLIC_URL,
    `${PUBLIC_URL}/`,
  ]) {
    try {
      const ticket = await verifier.verifyIdToken({ idToken: token, audience });
      const payload = ticket.getPayload();
      if (payload?.email_verified && payload.email === SERVICE_ACCOUNT)
        return audience;
      throw new Error("WRONG_SERVICE_ACCOUNT");
    } catch (error) {
      if ((error as Error).message === "WRONG_SERVICE_ACCOUNT") throw error;
    }
  }
  throw new Error("BAD_SYSTEM_TOKEN");
}

/** P13: the user's Google identity, from the signed user ID token. */
async function verifyUser(event: AddonEvent) {
  const idToken = event.authorizationEventObject?.userIdToken;
  if (!idToken) return { verified: false, reason: "NO_USER_ID_TOKEN" };
  if (!CLIENT_ID) {
    // Setup aid: report the token's audience (the add-on's OAuth client ID)
    // so it can be configured. Nothing is trusted until it is verified.
    const payload = JSON.parse(
      Buffer.from(idToken.split(".")[1] ?? "", "base64url").toString("utf8") ||
        "{}",
    ) as { aud?: string };
    return {
      verified: false,
      reason: "NO_CLIENT_ID_CONFIGURED",
      setAddonClientIdTo: payload.aud ?? null,
    };
  }
  const ticket = await verifier.verifyIdToken({ idToken, audience: CLIENT_ID });
  const payload = ticket.getPayload()!;
  // Only a hash of the stable account ID is recorded.
  return {
    verified: true,
    subSha256: sha256(payload.sub),
    emailVerified: payload.email_verified ?? null,
  };
}

async function gmailGet(event: AddonEvent, path: string) {
  const started = Date.now();
  const response = await fetch(`${GMAIL}${path}`, {
    headers: {
      authorization: `Bearer ${event.authorizationEventObject?.userOAuthToken ?? ""}`,
      "x-goog-gmail-access-token": event.gmail?.accessToken ?? "",
    },
  });
  const body = (await response.json().catch(() => null)) as Record<
    string,
    any
  > | null;
  return { status: response.status, ms: Date.now() - started, body };
}

const errorOf = (body: Record<string, any> | null) => ({
  reason: body?.error?.errors?.[0]?.reason ?? body?.error?.status ?? null,
  message: body?.error?.message
    ? String(body.error.message).slice(0, 160)
    : null,
});

const card = (
  title: string,
  text: string,
  buttons: { label: string; path: string }[] = [],
) => ({
  action: {
    navigations: [
      {
        pushCard: {
          header: { title },
          sections: [
            {
              widgets: [
                { textParagraph: { text: text.replace(/</g, "&lt;") } },
                ...buttons.map((button) => ({
                  buttonList: {
                    buttons: [
                      {
                        text: button.label,
                        onClick: {
                          action: { function: `${PUBLIC_URL}${button.path}` },
                        },
                      },
                    ],
                  },
                })),
              ],
            },
          ],
        },
      },
    ],
  },
});

/** Simulated asynchronous investigation (P12): no AI, no external calls. */
const jobs = new Map<
  string,
  { owner: string; startedAt: number; stage: string; done: boolean }
>();
function startJob(owner: string) {
  const id = randomUUID();
  const job = { owner, startedAt: Date.now(), stage: "intake", done: false };
  jobs.set(id, job);
  const stages = ["header analysis", "content analysis", "verdict", "report"];
  stages.forEach((stage, index) =>
    setTimeout(
      () => {
        job.stage = stage;
        if (index === stages.length - 1) job.done = true;
      },
      (index + 1) * 22_500,
    ),
  );
  return id;
}

let lastJob: string | null = null;
/** Only the previous message's ID is kept (never a token), for P-OTHER. */
let previousMessageId: string | null = null;

const handlers: Record<
  string,
  (event: AddonEvent, ctx: { audience: string; url: URL }) => Promise<unknown>
> = {
  /** Homepage and contextual trigger: no Gmail call unless P8 probing is on. */
  async "/open"(event) {
    const probe = process.env.PROBE_ON_OPEN === "1";
    const result: Record<string, unknown> = {
      case: probe ? "P8" : "P1",
      event: {
        messageId: Boolean(event.gmail?.messageId),
        threadId: Boolean(event.gmail?.threadId),
        messageToken: Boolean(event.gmail?.accessToken),
        userOAuthToken: Boolean(event.authorizationEventObject?.userOAuthToken),
        userIdToken: Boolean(event.authorizationEventObject?.userIdToken),
        authorizedScopes:
          event.authorizationEventObject?.authorizedScopes ?? null,
        platform: event.commonEventObject?.platform ?? null,
      },
    };
    if (probe && event.gmail?.messageId) {
      const r = await gmailGet(
        event,
        `${event.gmail.messageId}?format=metadata`,
      );
      result.metadataOnOpen = { status: r.status, ...errorOf(r.body) };
    }
    record(probe ? "P8" : "P1", result);
    return card(
      "MailShield POC (HTTP)",
      "Nothing from this email has been read. Deep Check sends this email to the test server, which records only sizes and hashes.",
      event.gmail?.messageId
        ? [
            { label: "Send and analyze (consent)", path: "/start" },
            { label: "P-OTHER: try the previous message", path: "/other" },
            { label: "Timeout probe: answer after 25 s", path: "/delay?s=25" },
            { label: "Timeout probe: answer after 35 s", path: "/delay?s=35" },
          ]
        : [],
    );
  },

  /** The consent click: fetch once, verify, start the asynchronous job. */
  async "/start"(event) {
    const started = Date.now();
    const user = await verifyUser(event);
    const id = event.gmail?.messageId ?? "";
    const scopes = event.authorizationEventObject?.authorizedScopes ?? [];
    const result: Record<string, any> = {
      case: "P2-P7,P12",
      user,
      authorizedScopes: scopes,
    };
    const meta = await gmailGet(event, `${id}?format=metadata`);
    result.P2_metadata = {
      status: meta.status,
      ms: meta.ms,
      headerCount: meta.body?.payload?.headers?.length ?? null,
      ...errorOf(meta.body),
    };
    const full = await gmailGet(event, `${id}?format=full`);
    const parts: any[] = [];
    const walk = (p: any) => {
      if (!p) return;
      parts.push(p);
      (p.parts ?? []).forEach(walk);
    };
    walk(full.body?.payload);
    result.P3_full = {
      status: full.status,
      ms: full.ms,
      partCount: parts.length,
      bodyBytesInline: parts.reduce((t, p) => t + (p.body?.size ?? 0), 0),
      ...errorOf(full.body),
    };
    const raw = await gmailGet(event, `${id}?format=raw`);
    result.P4_raw = { status: raw.status, ms: raw.ms, ...errorOf(raw.body) };
    if (raw.status === 200 && raw.body?.raw) {
      const bytes = Buffer.from(raw.body.raw, "base64url");
      const headerBlock = bytes.toString("latin1").split(/\r?\n\r?\n/)[0];
      const names = (headerBlock.match(/^[A-Za-z0-9-]+(?=:)/gm) ?? []).map(
        (n) => n.toLowerCase(),
      );
      result.P4_raw = {
        ...result.P4_raw,
        bytes: bytes.length,
        sha256: sha256(bytes),
        receivedCount: names.filter((n) => n === "received").length,
        has: Object.fromEntries(
          [
            "authentication-results",
            "dkim-signature",
            "arc-authentication-results",
            "received-spf",
            "return-path",
            "message-id",
          ].map((h) => [h, names.includes(h)]),
        ),
      };
      // P6 (from raw): attachments parsed locally, hashes only.
      const parsed = await PostalMime.parse(bytes);
      result.P6_attachments_from_raw = parsed.attachments.map((a) => ({
        bytes: Buffer.from(a.content as ArrayBuffer).length,
        sha256: sha256(Buffer.from(a.content as ArrayBuffer)),
      }));
      // P7: independent SPF, DKIM, DMARC verification (local DNS).
      try {
        const auth = await verifyEmailAuthentication(
          bytes,
          { clientIp: null, mailFrom: null, helo: null },
          systemResolver,
        );
        result.P7_auth = {
          spf: auth.spf,
          dkim: auth.dkim,
          dmarc: auth.dmarc,
          aligned: auth.aligned,
        };
      } catch (error) {
        result.P7_auth = { error: (error as Error).message.slice(0, 120) };
      }
    }
    // P6 (REST): attachments.get with the per-message token.
    const attachmentParts = parts
      .filter((p) => p.body?.attachmentId)
      .slice(0, 3);
    result.P6_attachments_rest = [];
    for (const part of attachmentParts) {
      const r = await gmailGet(
        event,
        `${id}/attachments/${part.body.attachmentId}`,
      );
      result.P6_attachments_rest.push(
        r.status === 200 && r.body?.data
          ? {
              status: 200,
              bytes: Buffer.from(r.body.data, "base64url").length,
              sha256: sha256(Buffer.from(r.body.data, "base64url")),
            }
          : { status: r.status, ...errorOf(r.body) },
      );
    }
    previousMessageId = id;
    // The tokens are not kept: nothing below can use them.
    lastJob = startJob(
      user.verified ? (user as { subSha256: string }).subSha256 : "unverified",
    );
    result.P12 = {
      endpointMsBeforeResponse: Date.now() - started,
      jobStarted: true,
    };
    record("start", result);
    return card(
      "Deep Check started (simulated)",
      `Fetched and checked in ${Date.now() - started} ms. The simulated investigation takes about 90 s. Use Refresh to see progress.`,
      [{ label: "Refresh", path: "/status" }],
    );
  },

  /** P-OTHER: this message's token must not open a different message. */
  async "/other"(event) {
    const current = event.gmail?.messageId;
    const result: Record<string, unknown> = { case: "P-OTHER" };
    if (!previousMessageId || previousMessageId === current)
      result.skipped = "Run Send and analyze on a DIFFERENT message first.";
    else {
      for (const format of ["metadata", "raw"]) {
        const r = await gmailGet(
          event,
          `${previousMessageId}?format=${format}`,
        );
        result[`otherMessage_${format}`] = {
          status: r.status,
          ...errorOf(r.body),
        };
      }
      const list = await gmailGet(event, "?maxResults=1");
      result.list = { status: list.status, ...errorOf(list.body) };
    }
    record("P-OTHER", result);
    return card("P-OTHER result", JSON.stringify(result));
  },

  /** P12: status by user action; only the job's owner may read it. */
  async "/status"(event) {
    const user = await verifyUser(event);
    const job = lastJob ? jobs.get(lastJob) : undefined;
    const owner = user.verified
      ? (user as { subSha256: string }).subSha256
      : "unverified";
    const result = job
      ? {
          case: "P12-status",
          ownerMatches: job.owner === owner,
          stage: job.stage,
          done: job.done,
          ageSeconds: Math.round((Date.now() - job.startedAt) / 1000),
        }
      : { case: "P12-status", job: null };
    record("status", result);
    return card(
      "Deep Check status (simulated)",
      JSON.stringify(result),
      job && !job.done ? [{ label: "Refresh", path: "/status" }] : [],
    );
  },

  /** P12b: what happens when the add-on answers after N seconds. */
  async "/delay"(_event, { url }) {
    const seconds = Math.min(60, Number(url.searchParams.get("s") ?? 25));
    const started = Date.now();
    await new Promise((resolve) => setTimeout(resolve, seconds * 1000));
    record(`delay-${seconds}s`, {
      case: "P12b",
      requestedSeconds: seconds,
      answeredAfterMs: Date.now() - started,
    });
    return card(
      "Timeout probe",
      `Answered after ${seconds} s. If you can read this, Gmail waited.`,
    );
  },
};

createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", PUBLIC_URL);
  const handler = handlers[url.pathname];
  const reply = (status: number, body: unknown) => {
    res.writeHead(status, { "content-type": "application/json" });
    res.end(JSON.stringify(body));
  };
  if (req.method !== "POST" || !handler)
    return reply(404, { error: "NOT_FOUND" });
  let audience: string;
  try {
    audience = await verifyGoogle(req, url.pathname);
  } catch (error) {
    // P15: forged or unsigned requests are rejected without detail.
    record("P15-rejected", {
      path: url.pathname,
      reason: (error as Error).message,
    });
    return reply(401, { error: "UNAUTHORIZED" });
  }
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(chunk as Buffer);
  try {
    const event = JSON.parse(
      Buffer.concat(chunks).toString("utf8"),
    ) as AddonEvent;
    reply(200, await handler(event, { audience, url }));
    console.log(`${url.pathname}: 200 (system token audience: ${audience})`);
  } catch (error) {
    console.error(`${url.pathname}: ${(error as Error).message.slice(0, 160)}`);
    reply(200, card("POC error", (error as Error).message.slice(0, 160)));
  }
}).listen(PORT, "127.0.0.1", () =>
  console.log(
    `POC add-on server on http://127.0.0.1:${PORT} (public: ${PUBLIC_URL})`,
  ),
);
