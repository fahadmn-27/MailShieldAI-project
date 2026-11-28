import {
  createCipheriv,
  createDecipheriv,
  hkdfSync,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";
export function sealWithKey(value: string, key: Buffer) {
  if (key.length !== 32) throw new Error("Encryption key must be 32 bytes.");
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([
    cipher.update(value, "utf8"),
    cipher.final(),
  ]);
  return [
    "v1",
    iv.toString("base64url"),
    cipher.getAuthTag().toString("base64url"),
    encrypted.toString("base64url"),
  ].join(".");
}
export function openWithKey(value: string, key: Buffer) {
  if (key.length !== 32) throw new Error("Encryption key must be 32 bytes.");
  const [version, iv, tag, payload] = value.split(".");
  if (version !== "v1" || !iv || !tag || !payload)
    throw new Error("Invalid encrypted value.");
  const decipher = createDecipheriv(
    "aes-256-gcm",
    key,
    Buffer.from(iv, "base64url"),
  );
  decipher.setAuthTag(Buffer.from(tag, "base64url"));
  return Buffer.concat([
    decipher.update(Buffer.from(payload, "base64url")),
    decipher.final(),
  ]).toString("utf8");
}
export function constantTimeEqual(a: string, b: string) {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}

/**
 * Binary AES-256-GCM envelope: version(1) | iv(12) | tag(16) | ciphertext.
 * `aad` binds the ciphertext to its owner and content so a row copied to
 * another user or another email fails authentication on decryption.
 */
const BYTES_ENVELOPE_VERSION = 1;
export function sealBytesWithKey(value: Uint8Array, key: Buffer, aad: string) {
  if (key.length !== 32) throw new Error("Encryption key must be 32 bytes.");
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(Buffer.from(aad, "utf8"));
  const encrypted = Buffer.concat([cipher.update(value), cipher.final()]);
  return Buffer.concat([
    Buffer.from([BYTES_ENVELOPE_VERSION]),
    iv,
    cipher.getAuthTag(),
    encrypted,
  ]);
}
export function openBytesWithKey(value: Uint8Array, key: Buffer, aad: string) {
  if (key.length !== 32) throw new Error("Encryption key must be 32 bytes.");
  const envelope = Buffer.from(value);
  if (envelope.length < 29 || envelope[0] !== BYTES_ENVELOPE_VERSION)
    throw new Error("Invalid encrypted value.");
  const decipher = createDecipheriv(
    "aes-256-gcm",
    key,
    envelope.subarray(1, 13),
  );
  decipher.setAAD(Buffer.from(aad, "utf8"));
  decipher.setAuthTag(envelope.subarray(13, 29));
  return Buffer.concat([
    decipher.update(envelope.subarray(29)),
    decipher.final(),
  ]);
}
/** Derives an independent 32-byte key so one master secret never encrypts two kinds of data directly. */
export function deriveSubkey(master: Buffer, purpose: string) {
  if (master.length !== 32) throw new Error("Master key must be 32 bytes.");
  return Buffer.from(hkdfSync("sha256", master, "mailshield", purpose, 32));
}
