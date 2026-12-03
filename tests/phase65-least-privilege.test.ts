import test from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import {
  RESTRICTED_GMAIL_SCOPES,
  assertScopesAllowed,
  gmailIntegrationEnabled,
} from "../lib/gmail/integration-mode";

/* Phase 6.5 (Option C): least-privilege defaults, checked without a database. */

const ADDON_SCOPES = [
  "https://www.googleapis.com/auth/gmail.addons.execute",
  "https://www.googleapis.com/auth/gmail.addons.current.message.action",
  "https://www.googleapis.com/auth/userinfo.email",
  "openid",
  "email",
  "profile",
];

test("the dormant website Gmail integration needs both explicit flags", () => {
  assert.equal(gmailIntegrationEnabled({}), false);
  assert.equal(
    gmailIntegrationEnabled({ GMAIL_MONITORING_ENABLED: "true" }),
    false,
  );
  assert.equal(
    gmailIntegrationEnabled({ GMAIL_RESTRICTED_SCOPES_VERIFIED: "true" }),
    false,
  );
  assert.equal(
    gmailIntegrationEnabled({
      GMAIL_MONITORING_ENABLED: "true",
      GMAIL_RESTRICTED_SCOPES_VERIFIED: "true",
    }),
    true,
  );
});

test("every restricted Gmail scope is refused by default; add-on and sign-in scopes are allowed", () => {
  for (const scope of RESTRICTED_GMAIL_SCOPES)
    assert.throws(
      () => assertScopesAllowed([scope], {}),
      /GMAIL_RESTRICTED_SCOPE_BLOCKED/,
      scope,
    );
  assertScopesAllowed(ADDON_SCOPES, {});
});

test("each website Gmail route handler starts with the dormant-integration guard", () => {
  for (const name of [
    "connect",
    "callback",
    "upgrade",
    "sync",
    "import",
    "monitor",
    "pubsub",
    "maintenance",
    "diagnostics",
  ]) {
    const source = readFileSync(`app/api/gmail/${name}/route.ts`, "utf8");
    const handler = source.match(
      /export async function (GET|POST)\([^)]*\) \{\n((?:\s*\/\/[^\n]*\n)*)\s*([^\n]+)/,
    );
    assert(handler, name);
    assert.equal(
      handler[3].trim(),
      "if (!gmailIntegrationEnabled()) return gmailDisabledResponse();",
      name,
    );
  }
  // Disconnect stays available so that old grants can be revoked.
  assert(
    !readFileSync("app/api/gmail/disconnect/route.ts", "utf8").includes(
      "gmailDisabledResponse",
    ),
  );
});

test("no source file merges earlier Google grants (include_granted_scopes: true)", () => {
  const files: string[] = [];
  const walk = (dir: string) => {
    for (const name of readdirSync(dir)) {
      if (["node_modules", "generated", ".next"].includes(name)) continue;
      const path = join(dir, name);
      if (statSync(path).isDirectory()) walk(path);
      else if (/\.(ts|tsx)$/.test(name)) files.push(path);
    }
  };
  walk("lib");
  walk("app");
  for (const file of files)
    assert(
      !/include_granted_scopes:\s*true/.test(readFileSync(file, "utf8")),
      file,
    );
});

test("the add-on endpoint verifies Google's signature before reading the body, and logs no request data", () => {
  const route = readFileSync(
    new URL("../app/api/addon/gmail/[action]/route.ts", import.meta.url),
    "utf8",
  );
  const verifyAt = route.indexOf("verifyGoogleRequest(request.headers");
  assert.ok(verifyAt > 0);
  assert.ok(verifyAt < route.indexOf("request.text()"));
  assert.ok(verifyAt < route.indexOf("verifyAddonUser(event)"));
  // Granular consent: the missing-identity prompt comes after Google's
  // signature check and before any attempt to identify the user.
  const identityAt = route.indexOf("identityScopeMissing(event)");
  assert.ok(verifyAt < identityAt);
  assert.ok(identityAt < route.indexOf("verifyAddonUser(event)"));
  for (const file of [
    "../app/api/addon/gmail/[action]/route.ts",
    "../lib/addon/service.ts",
    "../lib/addon/ingest.ts",
    "../lib/addon/verify.ts",
  ]) {
    const source = readFileSync(new URL(file, import.meta.url), "utf8");
    for (const call of source.matchAll(/console\.\w+\(([\s\S]*?)\);/g))
      assert.doesNotMatch(call[1], /event|token|text|body|raw|fetched/i, file);
  }
});
