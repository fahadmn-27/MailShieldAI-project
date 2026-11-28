import test from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import {
  deriveSubkey,
  openBytesWithKey,
  sealBytesWithKey,
} from "../lib/crypto-core";
import {
  captureHeaders,
  headerValues,
  HEADER_COUNT_LIMIT,
  HEADER_VALUE_LIMIT,
} from "../lib/headers-core";
import { hashAttachment } from "../lib/attachment-hash";
import {
  openRawMessage,
  rawMessageKey,
  sealRawMessage,
} from "../lib/raw-message-core";
import { parseEml } from "../lib/eml-core";
import { parseGmailMessage } from "../lib/gmail/parser";

const encoded = (value: string | Buffer) =>
  Buffer.from(value).toString("base64url");

test("binary envelope round-trips and rejects tampering or a different binding", () => {
  const key = randomBytes(32);
  const data = Buffer.from("raw message bytes \u0000ÿ");
  const sealed = sealBytesWithKey(data, key, "user-a|hash");
  assert.deepEqual(openBytesWithKey(sealed, key, "user-a|hash"), data);
  assert.throws(() => openBytesWithKey(sealed, key, "user-b|hash"));
  const tampered = Buffer.from(sealed);
  tampered[tampered.length - 1] ^= 1;
  assert.throws(() => openBytesWithKey(tampered, key, "user-a|hash"));
  assert.throws(() => openBytesWithKey(sealed, randomBytes(32), "user-a|hash"));
});

test("raw-message key is derived separately from the token key", () => {
  const master = randomBytes(32);
  const rawKey = rawMessageKey(master);
  assert.equal(rawKey.length, 32);
  assert.notDeepEqual(rawKey, master);
  assert.deepEqual(rawKey, rawMessageKey(master));
  assert.notDeepEqual(rawKey, deriveSubkey(master, "another-purpose"));
});

test("stored raw EML opens only for its owner and fails closed on integrity errors", () => {
  const key = rawMessageKey(randomBytes(32));
  const bytes = Buffer.from("From: a@example.com\r\nSubject: x\r\n\r\nbody");
  const sealed = sealRawMessage(bytes, "user-1", key);
  assert.equal(sealed.sha256, createHash("sha256").update(bytes).digest("hex"));
  assert.equal(sealed.sizeBytes, bytes.length);
  const record = { ...sealed, userId: "user-1" };
  assert.deepEqual(openRawMessage(record, "user-1", key), bytes);
  assert.throws(
    () => openRawMessage(record, "user-2", key),
    /RAW_MESSAGE_FORBIDDEN/,
  );
  // A row moved to another owner fails authentication even if the ID check is bypassed.
  assert.throws(() =>
    openRawMessage({ ...record, userId: "user-2" }, "user-2", key),
  );
  assert.throws(() =>
    openRawMessage({ ...record, sha256: "0".repeat(64) }, "user-1", key),
  );
  assert.throws(
    () => openRawMessage({ ...record, keyVersion: "raw-v0" }, "user-1", key),
    /RAW_MESSAGE_KEY_UNSUPPORTED/,
  );
});

test("header capture keeps order and repeats, and bounds count and size", () => {
  const captured = captureHeaders([
    { name: "Received", value: "from c by d" },
    { name: "Received", value: "from a by b" },
    { name: "DKIM-Signature", value: "v=1; d=example.com" },
    { name: "Bad\nName", value: "x" },
    { name: "", value: "ignored" },
    { name: "X-Null", value: "a\0b" },
  ]);
  assert.equal(captured.version, 1);
  assert.equal(captured.truncated, false);
  assert.deepEqual(headerValues(captured, "received"), [
    "from c by d",
    "from a by b",
  ]);
  assert.deepEqual(headerValues(captured, "dkim-signature"), [
    "v=1; d=example.com",
  ]);
  assert.deepEqual(headerValues(captured, "BadName"), ["x"]);
  assert.deepEqual(headerValues(captured, "x-null"), ["ab"]);
  assert.deepEqual(headerValues(null, "received"), []);

  const many = captureHeaders(
    Array.from({ length: HEADER_COUNT_LIMIT + 5 }, (_, i) => ({
      name: `X-${i}`,
      value: "v",
    })),
  );
  assert.equal(many.headers.length, HEADER_COUNT_LIMIT);
  assert.equal(many.truncated, true);
  const long = captureHeaders([
    { name: "X-Long", value: "a".repeat(HEADER_VALUE_LIMIT + 10) },
  ]);
  assert.equal(long.headers[0].value.length, HEADER_VALUE_LIMIT);
  assert.equal(long.truncated, true);
});

test("attachment hashing matches known SHA-256 and MD5 digests", () => {
  assert.deepEqual(hashAttachment(Buffer.from("abc")), {
    sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    md5: "900150983cd24fb0d6963f7d28e17f72",
  });
});

test("EML parsing captures the full header chain and attachment digests without keeping bytes", async () => {
  const attachment = Buffer.from("%PDF-1.4 fictional test attachment");
  const raw = Buffer.from(
    [
      "Received: from relay.example (relay.example [192.0.2.10]) by mx.example; Mon, 28 Sep 2026 10:00:02 +0000",
      "Received: from origin.example (origin.example [198.51.100.7]) by relay.example; Mon, 28 Sep 2026 10:00:01 +0000",
      "DKIM-Signature: v=1; a=rsa-sha256; d=sender.example; s=s1; b=abc",
      "Authentication-Results: mx.example; spf=pass; dkim=pass; dmarc=pass",
      "From: Sender <sender@sender.example>",
      "To: user@example.net",
      "Subject: Header capture",
      "MIME-Version: 1.0",
      'Content-Type: multipart/mixed; boundary="b1"',
      "",
      "--b1",
      "Content-Type: text/plain; charset=utf-8",
      "",
      "Hello",
      "--b1",
      'Content-Type: application/pdf; name="report.pdf"',
      'Content-Disposition: attachment; filename="report.pdf"',
      "Content-Transfer-Encoding: base64",
      "",
      attachment.toString("base64"),
      "--b1--",
    ].join("\r\n"),
  );
  const parsed = await parseEml(raw, "capture.eml");
  assert.equal(headerValues(parsed.rawHeaders, "received").length, 2);
  assert.match(
    headerValues(parsed.rawHeaders, "received")[1],
    /198\.51\.100\.7/,
  );
  assert.equal(headerValues(parsed.rawHeaders, "DKIM-Signature").length, 1);
  assert.equal(parsed.rawHeaders.headers[0].name, "Received");
  assert.deepEqual(parsed.attachments, [
    {
      fileName: "report.pdf",
      mimeType: "application/pdf",
      sizeBytes: attachment.length,
      ...hashAttachment(attachment),
    },
  ]);
  assert(!("content" in parsed.attachments[0]));
});

test("existing EML fixture still parses with the original fields unchanged", async () => {
  const raw = await readFile(
    new URL("./fixtures/phase3-upload.eml", import.meta.url),
  );
  const parsed = await parseEml(raw, "phase3-upload.eml");
  assert.equal(parsed.subject, "URGENT account verification");
  assert.equal(
    parsed.selectedHeaders.authenticationResults,
    "mx.example; spf=fail; dkim=pass; dmarc=fail",
  );
  assert.deepEqual(headerValues(parsed.rawHeaders, "reply-to"), [
    "capture@different.example",
  ]);
});

test("Gmail parsing captures all headers, inline attachment digests, and attachment IDs", () => {
  const inline = Buffer.from("inline attachment bytes");
  const parsed = parseGmailMessage({
    id: "m-2",
    payload: {
      mimeType: "multipart/mixed",
      headers: [
        { name: "Received", value: "from x by y" },
        { name: "Received", value: "from w by x" },
        { name: "ARC-Seal", value: "i=1; a=rsa-sha256" },
        { name: "From", value: "a@example.com" },
      ],
      parts: [
        { mimeType: "text/plain", body: { data: encoded("Body") } },
        {
          mimeType: "text/plain",
          filename: "small.txt",
          body: { data: encoded(inline), size: inline.length },
        },
        {
          mimeType: "application/zip",
          filename: "large.zip",
          body: { attachmentId: "att-9", size: 900000 },
        },
      ],
    },
  });
  assert.deepEqual(headerValues(parsed.rawHeaders, "received"), [
    "from x by y",
    "from w by x",
  ]);
  assert.deepEqual(headerValues(parsed.rawHeaders, "arc-seal"), [
    "i=1; a=rsa-sha256",
  ]);
  assert.deepEqual(parsed.attachments[0], {
    fileName: "small.txt",
    mimeType: "text/plain",
    sizeBytes: inline.length,
    gmailAttachmentId: null,
    ...hashAttachment(inline),
  });
  assert.deepEqual(parsed.attachments[1], {
    fileName: "large.zip",
    mimeType: "application/zip",
    sizeBytes: 900000,
    gmailAttachmentId: "att-9",
    sha256: null,
    md5: null,
  });
  assert.equal(parsed.plainTextBody, "Body");
});
