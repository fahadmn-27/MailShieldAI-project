import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";

/*
 * Local fake Gmail API for monitoring tests. It records every request and
 * deliberately over-answers message reads with a canary in the snippet,
 * raw MIME, body, parts, and an extra header, so tests can prove that the
 * automatic path never asks for or keeps content.
 */

export type Seen = {
  method: string;
  path: string;
  query: Record<string, string[]>;
  body: string;
};

export type FakeGmailOptions = {
  canary: string;
  headers: { name: string; value: string }[];
  /** Per-message headers (default: `headers`). */
  headersById?: Record<string, { name: string; value: string }[]>;
  /** Override the status of users.history.list (e.g. 401, 404, 429). */
  historyStatus?: number;
  historyRetryAfter?: string;
  messageIds?: string[];
  /** Listed in history but deleted before they can be read (404). */
  missingIds?: string[];
  profileHistoryId?: string;
  /** History ID returned by history.list (default "200"). */
  historyId?: string;
  /** Called for every request before it is answered (test hooks). */
  onRequest?: (seen: Seen) => Promise<void> | void;
  /** Labels on each message (label IDs), mutated by messages.modify. */
  messageLabels?: Record<string, string[]>;
  /** Existing labels in the mailbox (user labels, legacy MailShield labels). */
  labels?: { id: string; name: string; type: string }[];
  /** Reject label creation with a colour (400), as for an unsupported palette. */
  rejectLabelColors?: boolean;
  /** Status for every labels/modify call (e.g. 401, 403). */
  labelStatus?: number;
};

export type FakeState = {
  labels: { id: string; name: string; type: string; color?: unknown }[];
  messageLabels: Record<string, string[]>;
};

const b64 = (text: string) => Buffer.from(text).toString("base64url");

export function fakeGmail(options: FakeGmailOptions) {
  const seen: Seen[] = [];
  const state: FakeState = {
    labels: [
      { id: "INBOX", name: "INBOX", type: "system" },
      ...(options.labels ?? []),
    ],
    messageLabels: options.messageLabels ?? {},
  };
  let nextLabel = 1;
  const ids = options.messageIds ?? ["msg-1"];
  const server: Server = createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => (body += chunk));
    req.on("end", async () => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      const query: Record<string, string[]> = {};
      for (const [key, value] of url.searchParams)
        (query[key] ??= []).push(value);
      const entry = {
        method: req.method ?? "",
        path: url.pathname,
        query,
        body,
      };
      seen.push(entry);
      await options.onRequest?.(entry);
      res.setHeader("content-type", "application/json");
      const json = (status: number, data: unknown) => {
        res.statusCode = status;
        res.end(JSON.stringify(data));
      };
      const path = url.pathname;
      if (
        options.labelStatus &&
        (path.endsWith("/users/me/labels") || path.endsWith("/modify"))
      )
        return json(options.labelStatus, {
          error: { code: options.labelStatus, message: "fake label error" },
        });
      if (path.endsWith("/users/me/labels") && req.method === "GET")
        return json(200, { labels: state.labels });
      if (path.endsWith("/users/me/labels") && req.method === "POST") {
        const request = JSON.parse(body || "{}");
        if (options.rejectLabelColors && request.color)
          return json(400, { error: { code: 400, message: "Invalid color" } });
        if (state.labels.some((label) => label.name === request.name))
          return json(409, { error: { code: 409, message: "exists" } });
        const label = {
          id: `Label_${nextLabel++}`,
          name: request.name,
          type: "user",
          color: request.color,
        };
        state.labels.push(label);
        return json(200, label);
      }
      const modify = /\/users\/me\/messages\/([^/]+)\/modify$/.exec(path);
      if (modify) {
        const request = JSON.parse(body || "{}");
        const known = new Set(state.labels.map((label) => label.id));
        if ((request.addLabelIds ?? []).some((id: string) => !known.has(id)))
          return json(400, { error: { code: 400, message: "Invalid label" } });
        const current = state.messageLabels[modify[1]] ?? ["INBOX"];
        state.messageLabels[modify[1]] = [
          ...current.filter(
            (id) => !(request.removeLabelIds ?? []).includes(id),
          ),
          ...(request.addLabelIds ?? []).filter(
            (id: string) => !current.includes(id),
          ),
        ];
        return json(200, {
          id: modify[1],
          labelIds: state.messageLabels[modify[1]],
        });
      }
      if (path.endsWith("/users/me/history")) {
        if (options.historyStatus && options.historyStatus !== 200) {
          if (options.historyRetryAfter)
            res.setHeader("retry-after", options.historyRetryAfter);
          return json(options.historyStatus, {
            error: { code: options.historyStatus, message: "fake error" },
          });
        }
        return json(200, {
          history: [...ids, ...(options.missingIds ?? [])].map((id) => ({
            messagesAdded: [{ message: { id, labelIds: ["INBOX"] } }],
          })),
          historyId: options.historyId ?? "200",
        });
      }
      if (path.endsWith("/users/me/profile"))
        return json(200, {
          emailAddress: "x@example.test",
          historyId: options.profileHistoryId ?? "300",
        });
      if (path.endsWith("/users/me/watch"))
        return json(200, {
          historyId: "150",
          expiration: String(Date.now() + 7 * 24 * 3_600_000),
        });
      if (path.endsWith("/users/me/stop")) return json(204, {});
      if (path.endsWith("/users/me/messages"))
        return json(200, {
          messages: ids.map((id) => ({ id, threadId: `t-${id}` })),
        });
      const message = /\/users\/me\/messages\/([^/]+)$/.exec(path);
      if (message && ids.includes(message[1]))
        return json(200, {
          id: message[1],
          threadId: `t-${message[1]}`,
          labelIds: state.messageLabels[message[1]] ?? ["INBOX"],
          snippet: `${options.canary} snippet`,
          raw: b64(`${options.canary} raw MIME`),
          internalDate: String(Date.now()),
          payload: {
            mimeType: "multipart/mixed",
            headers: [
              ...(options.headersById?.[message[1]] ?? options.headers),
              { name: "X-Body-Leak", value: options.canary },
            ],
            body: { data: b64(`${options.canary} body`) },
            parts: [
              {
                mimeType: "text/plain",
                body: {
                  data: b64(`${options.canary} https://canary.example/`),
                },
              },
              {
                mimeType: "application/pdf",
                filename: `${options.canary}.pdf`,
                body: { attachmentId: "att-1", size: 100 },
              },
            ],
          },
        });
      return json(404, { error: { code: 404, message: "not found" } });
    });
  });
  return new Promise<{
    server: Server;
    seen: Seen[];
    root: string;
    state: FakeState;
  }>((resolve) =>
    server.listen(0, "127.0.0.1", () =>
      resolve({
        server,
        seen,
        state,
        root: `http://127.0.0.1:${(server.address() as { port: number }).port}/`,
      }),
    ),
  );
}

/** Every Gmail request must be metadata-only and non-destructive. */
export function assertMetadataOnly(seen: Seen[]) {
  for (const request of seen) {
    assert(!request.path.includes("/attachments"), request.path);
    assert.notEqual(request.query.format?.[0], "full");
    assert.notEqual(request.query.format?.[0], "raw");
    assert.notEqual(request.method, "DELETE");
    assert(
      !/\/(trash|untrash|send|drafts|import|insert|batchDelete|batchModify)/.test(
        request.path,
      ),
      request.path,
    );
  }
  for (const request of seen.filter((item) =>
    /\/messages\/[^/]+$/.test(item.path),
  )) {
    assert(
      ["metadata", "minimal"].includes(request.query.format?.[0] ?? ""),
      `format ${request.query.format}`,
    );
    const fields = request.query.fields?.[0] ?? "";
    assert(fields && !/snippet|parts|raw|body/.test(fields), fields);
  }
}

export const PHISHING_HEADERS = [
  { name: "From", value: '"PayPal Support" <alerts@paypa1-security.example>' },
  { name: "Reply-To", value: "collect@other-domain.example" },
  { name: "Return-Path", value: "<bounce@third.example>" },
  { name: "To", value: "victim@example.com" },
  { name: "Subject", value: "URGENT: verify your password now" },
  { name: "Date", value: new Date().toUTCString() },
  {
    name: "Authentication-Results",
    value: "mx.google.com; spf=fail; dkim=fail; dmarc=fail",
  },
  {
    name: "Received",
    value:
      "from mail.third.example (mail.third.example [45.155.205.233]) by mx.google.com; Mon, 30 Nov 2026 10:00:00 +0000",
  },
];
