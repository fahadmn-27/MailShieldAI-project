import type { gmail_v1 } from "googleapis";
import { captureHeaders, type CapturedHeaders } from "../headers-core";

/*
 * Metadata-only Gmail access for automatic (Basic) analysis.
 *
 * Every message read uses format "metadata", an allowed-header list, and a
 * response field mask that excludes the snippet, body, and MIME parts. The
 * response is sanitized again here, so a change on Google's side cannot let
 * content through. Label writes may only add or remove MailShield's own labels.
 */

export const METADATA_HEADERS = [
  "From",
  "Sender",
  "Reply-To",
  "Return-Path",
  "To",
  "Cc",
  "Subject",
  "Date",
  "Message-ID",
  /** Thread headers (message IDs only), for the fake-reply check (Phase 7b). */
  "In-Reply-To",
  "References",
  /** Marks a capture that includes the thread headers (Phase 7b). */
  "MIME-Version",
  "Received",
  "Received-SPF",
  "Authentication-Results",
  "ARC-Authentication-Results",
  "DKIM-Signature",
  "Content-Type",
  "List-Id",
  "Precedence",
] as const;

/** Partial-response mask: no snippet, no payload.parts, no payload.body. */
export const METADATA_FIELDS =
  "id,threadId,labelIds,historyId,internalDate,sizeEstimate,payload/mimeType,payload/headers";

const ALLOWED = new Set(METADATA_HEADERS.map((name) => name.toLowerCase()));

export type MetadataMessage = {
  id: string;
  threadId: string | null;
  labelIds: string[];
  internalDate: string | null;
  sizeEstimate: number | null;
  mimeType: string | null;
  headers: { name: string; value: string }[];
};

/** DKIM-Signature keeps only its domain and selector; the rest is dropped. */
function reduceHeader(name: string, value: string) {
  const lower = name.toLowerCase();
  if (lower === "dkim-signature") {
    const tags = Object.fromEntries(
      value
        .split(";")
        .map((part) => part.trim().split("="))
        .filter(([key]) => key === "d" || key === "s")
        .map(([key, ...rest]) => [key, rest.join("=").trim()]),
    );
    return [tags.d && `d=${tags.d}`, tags.s && `s=${tags.s}`]
      .filter(Boolean)
      .join("; ");
  }
  if (lower === "content-type")
    return value.split(";")[0].trim().toLowerCase().slice(0, 100);
  return value;
}

/**
 * Keeps only allowed fields and headers. Anything else Google returns
 * (snippet, parts, body data, raw) is dropped and reported.
 */
export function sanitizeMetadataMessage(message: gmail_v1.Schema$Message): {
  message: MetadataMessage;
  dropped: string[];
} {
  if (!message.id) throw new Error("GMAIL_MESSAGE_ID_MISSING");
  const dropped: string[] = [];
  if (message.snippet) dropped.push("snippet");
  if (message.raw) dropped.push("raw");
  if (message.payload?.parts?.length) dropped.push("payload.parts");
  if (message.payload?.body?.data || message.payload?.body?.attachmentId)
    dropped.push("payload.body");
  const headers = (message.payload?.headers ?? [])
    .filter(
      (item): item is { name: string; value: string } =>
        typeof item.name === "string" &&
        typeof item.value === "string" &&
        ALLOWED.has(item.name.toLowerCase()),
    )
    .map((item) => ({
      name: item.name,
      value: reduceHeader(item.name, item.value),
    }));
  return {
    message: {
      id: message.id,
      threadId: message.threadId ?? null,
      labelIds: (message.labelIds ?? []).filter(
        (id): id is string => typeof id === "string",
      ),
      internalDate: message.internalDate ?? null,
      sizeEstimate:
        typeof message.sizeEstimate === "number" ? message.sizeEstimate : null,
      mimeType:
        reduceHeader("content-type", message.payload?.mimeType ?? "") || null,
      headers,
    },
    dropped,
  };
}

function header(message: MetadataMessage, name: string) {
  return (
    message.headers
      .find((item) => item.name.toLowerCase() === name.toLowerCase())
      ?.value.trim() || null
  );
}
const addresses = (value: string | null) =>
  value
    ? value
        .split(",")
        .map((item) => item.trim())
        .filter(Boolean)
    : [];

export type ParsedMetadata = {
  gmailMessageId: string;
  gmailThreadId: string | null;
  sender: string | null;
  replyTo: string | null;
  recipients: { to: string[]; cc: string[]; bcc: string[] };
  subject: string | null;
  receivedAt: Date | null;
  selectedHeaders: Record<string, string | null>;
  rawHeaders: CapturedHeaders;
  /** True when the top-level type is multipart/mixed (an attachment is likely). */
  attachmentLikely: boolean;
  labelIds: string[];
};

export function parseMetadataMessage(message: MetadataMessage): ParsedMetadata {
  const date = header(message, "Date");
  const internal = message.internalDate
    ? new Date(Number(message.internalDate))
    : null;
  const parsedDate = date ? new Date(date) : internal;
  return {
    gmailMessageId: message.id,
    gmailThreadId: message.threadId,
    sender: header(message, "From"),
    replyTo: header(message, "Reply-To"),
    recipients: {
      to: addresses(header(message, "To")),
      cc: addresses(header(message, "Cc")),
      bcc: [],
    },
    subject: header(message, "Subject"),
    receivedAt:
      parsedDate && !Number.isNaN(parsedDate.getTime()) ? parsedDate : null,
    selectedHeaders: {
      authenticationResults: header(message, "Authentication-Results"),
      messageId: header(message, "Message-ID"),
      returnPath: header(message, "Return-Path"),
    },
    rawHeaders: captureHeaders(message.headers),
    attachmentLikely: message.mimeType === "multipart/mixed",
    labelIds: message.labelIds,
  };
}

type GmailUsers = Pick<
  gmail_v1.Resource$Users,
  "getProfile" | "watch" | "stop"
> & {
  messages: Pick<gmail_v1.Resource$Users$Messages, "list" | "get" | "modify">;
  history: Pick<gmail_v1.Resource$Users$History, "list">;
  labels: Pick<gmail_v1.Resource$Users$Labels, "list" | "create">;
};

/**
 * The restricted Gmail surface used by automatic work. It exposes no way to
 * request full or raw messages, attachments, drafts, sending, or deletion.
 */
export function createMetadataGmail(api: { users: GmailUsers }) {
  const users = api.users;
  return {
    async getProfile() {
      const { data } = await users.getProfile({ userId: "me" });
      return {
        emailAddress: data.emailAddress ?? null,
        historyId: data.historyId ?? null,
      };
    },
    async listMessagePage(params: {
      labelIds: string[];
      maxResults: number;
      pageToken?: string;
    }) {
      const { data } = await users.messages.list({
        userId: "me",
        labelIds: params.labelIds,
        maxResults: params.maxResults,
        pageToken: params.pageToken,
        fields: "messages/id,nextPageToken",
      });
      return {
        ids: (data.messages ?? []).map((item) => item.id ?? "").filter(Boolean),
        nextPageToken: data.nextPageToken ?? null,
      };
    },
    async listMessageIds(params: { labelIds: string[]; maxResults: number }) {
      return (await this.listMessagePage(params)).ids;
    },
    async historyAdded(params: {
      startHistoryId: string;
      pageToken?: string;
      labelId: string;
    }) {
      const { data } = await users.history.list({
        userId: "me",
        startHistoryId: params.startHistoryId,
        pageToken: params.pageToken,
        labelId: params.labelId,
        historyTypes: ["messageAdded"],
        maxResults: 100,
        fields:
          "history/messagesAdded/message/id,history/messagesAdded/message/labelIds,nextPageToken,historyId",
      });
      return data;
    },
    async getMetadata(id: string) {
      const { data } = await users.messages.get({
        userId: "me",
        id,
        format: "metadata",
        metadataHeaders: [...METADATA_HEADERS],
        fields: METADATA_FIELDS,
      });
      return sanitizeMetadataMessage(data);
    },
    async labelIdsOf(id: string) {
      const { data } = await users.messages.get({
        userId: "me",
        id,
        format: "minimal",
        fields: "id,labelIds",
      });
      return (data.labelIds ?? []).filter(
        (item): item is string => typeof item === "string",
      );
    },
    async listLabels() {
      const { data } = await users.labels.list({ userId: "me" });
      return data.labels ?? [];
    },
    async createLabel(requestBody: gmail_v1.Schema$Label) {
      const { data } = await users.labels.create({
        userId: "me",
        requestBody,
      });
      return data;
    },
    /** Adds or removes only labels in `allowed` (MailShield's own). */
    async modifyMailShieldLabels(
      id: string,
      change: { addLabelIds: string[]; removeLabelIds: string[] },
      allowed: string[],
    ) {
      const permitted = new Set(allowed);
      const all = [...change.addLabelIds, ...change.removeLabelIds];
      if (!all.length) return;
      if (all.some((label) => !permitted.has(label)))
        throw new Error("LABEL_NOT_MAILSHIELD");
      await users.messages.modify({
        userId: "me",
        id,
        requestBody: change,
      });
    },
    async watch(topicName: string) {
      const { data } = await users.watch({
        userId: "me",
        requestBody: {
          topicName,
          labelIds: ["INBOX"],
          labelFilterBehavior: "include",
        },
      });
      return data;
    },
    async stop() {
      await users.stop({ userId: "me" });
    },
  };
}
export type MetadataGmail = ReturnType<typeof createMetadataGmail>;
