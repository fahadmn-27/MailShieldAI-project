import { generateKeyPairSync } from "node:crypto";

/*
 * Test helper: seals a synthetic message the way Gmail's MX does on delivery
 * (an ARC set by google.com with authserv-id mx.google.com), using a locally
 * generated key. The matching public key is served by the test resolver under
 * the selector below. Synthetic only: this is not Google's key.
 */
export const TEST_ARC_SELECTOR = "arc-test";
export const TEST_ARC_KEY_NAME = `${TEST_ARC_SELECTOR}._domainkey.google.com`;

const { privateKey, publicKey } = generateKeyPairSync("rsa", {
  modulusLength: 2048,
});
export const TEST_ARC_KEY_RECORD = [
  [
    `v=DKIM1; k=rsa; p=${publicKey.export({ type: "spki", format: "der" }).toString("base64")}`,
  ],
];

export async function sealAs(
  message: Buffer,
  options: {
    /** IP recorded in the sealed SPF comment. */
    ip: string;
    /** Envelope sender recorded in the sealed results. */
    mailFrom: string;
    spf?: "pass" | "fail" | "none" | "softfail";
    signingDomain?: string;
    authservId?: string;
  },
) {
  const { sealMessage } = await import("mailauth/lib/arc");
  const spf = options.spf ?? "pass";
  const domain = options.mailFrom.split("@").pop();
  const comment =
    spf === "pass"
      ? `google.com: domain of ${options.mailFrom} designates ${options.ip} as permitted sender`
      : `google.com: domain of ${options.mailFrom} does not designate ${options.ip} as permitted sender`;
  const seal = await sealMessage(message, {
    signingDomain: options.signingDomain ?? "google.com",
    selector: TEST_ARC_SELECTOR,
    privateKey: privateKey.export({ type: "pkcs8", format: "pem" }),
    authResults: `${options.authservId ?? "mx.google.com"}; spf=${spf} (${comment}) smtp.mailfrom=${options.mailFrom}; dmarc=pass header.from=${domain}`,
    cv: "none",
  } as never);
  return Buffer.concat([Buffer.from(seal as unknown as string), message]);
}

/** Sealed as Gmail's MX. */
export const sealAsGmail = (
  message: Buffer,
  options: { ip: string; mailFrom: string; spf?: "pass" | "fail" | "none" },
) => sealAs(message, options);
